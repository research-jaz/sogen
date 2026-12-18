#include "guest_file.hpp"

#include "../emulator_utils.hpp"
#include "../file_system.hpp"

#include <utils/finally.hpp>
#include <utils/string.hpp>
#include <limits>

namespace sogen
{

    namespace
    {
        std::u16string get_reopen_mode(const std::u16string& mode)
        {
            if (mode.starts_with(u'w'))
            {
                return u"r+b";
            }

            return mode;
        }

        void validate_writable_after_restore(const file_system& file_sys, const windows_path& path, const std::string_view saved_state)
        {
            if (!file_sys.is_writable(path))
            {
                throw std::runtime_error(path.string() + " was saved " + std::string(saved_state) + ", but its mount is not writable now");
            }
        }

        struct file_snapshot_identity
        {
            uint32_t device{};
            uint32_t mode{};
            uint64_t inode{};
            int64_t size{};
            int64_t modified_seconds{};
            int64_t modified_nanoseconds{};

            static file_snapshot_identity from(const struct compat_stat& stat)
            {
                return {
                    .device = stat.st_dev,
                    .mode = stat.st_mode,
                    .inode = stat.st_ino,
                    .size = stat.st_size,
                    .modified_seconds = static_cast<int64_t>(stat.st_mtimespec.tv_sec),
                    .modified_nanoseconds = static_cast<int64_t>(stat.st_mtimespec.tv_nsec),
                };
            }

            bool matches(const struct compat_stat& stat) const
            {
                return *this == from(stat);
            }

            bool operator==(const file_snapshot_identity&) const = default;

            void serialize(utils::buffer_serializer& buffer) const
            {
                buffer.write(this->device);
                buffer.write(this->mode);
                buffer.write(this->inode);
                buffer.write(this->size);
                buffer.write(this->modified_seconds);
                buffer.write(this->modified_nanoseconds);
            }

            void deserialize(utils::buffer_deserializer& buffer)
            {
                buffer.read(this->device);
                buffer.read(this->mode);
                buffer.read(this->inode);
                buffer.read(this->size);
                buffer.read(this->modified_seconds);
                buffer.read(this->modified_nanoseconds);
            }
        };

        file_snapshot_identity snapshot_identity(const file_system& file_sys, const windows_path& path, i_file& file)
        {
            const auto open_stat = file.stat();
            const auto path_stat = file_sys.stat(path);
            if (!open_stat || !path_stat)
            {
                throw std::runtime_error("An open file without a path cannot be restored from a snapshot");
            }

            const auto identity = file_snapshot_identity::from(*open_stat);
            if (!identity.matches(*path_stat))
            {
                throw std::runtime_error("An open file whose path names a different file cannot be restored from a snapshot");
            }

            return identity;
        }
    }

    guest_file::guest_file(file_system& file_sys, const windows_path& path, std::u16string mode, std::unique_ptr<i_file> io)
        : file_sys_(&file_sys),
          path_(path.lexically_normal()),
          mode_(std::move(mode)),
          io_(std::move(io)),
          identity_(this->io_ ? file_sys.get_file_identity(this->path_, *this->io_) : std::nullopt),
          state_(file_sys.open_file_state(path_))
    {
        if (!this->io_)
        {
            this->opened_stat_ = file_sys.stat(this->path_);
        }
    }

    guest_file::~guest_file()
    {
        this->release();
    }

    guest_file::guest_file(guest_file&& obj) noexcept
    {
        this->operator=(std::move(obj));
    }

    guest_file& guest_file::operator=(guest_file&& obj) noexcept
    {
        if (this != &obj)
        {
            this->release();
            this->file_sys_ = std::exchange(obj.file_sys_, nullptr);
            this->path_ = std::move(obj.path_);
            this->mode_ = std::move(obj.mode_);
            this->io_ = std::move(obj.io_);
            this->identity_ = std::exchange(obj.identity_, std::nullopt);
            this->rename_target_ = std::exchange(obj.rename_target_, std::nullopt);
            this->delete_on_close_ = std::exchange(obj.delete_on_close_, false);
            this->state_ = std::move(obj.state_);
            this->opened_stat_ = std::exchange(obj.opened_stat_, std::nullopt);
            this->posix_owner_ = std::exchange(obj.posix_owner_, 0);
        }

        return *this;
    }

    size_t guest_file::read(const std::span<std::byte> buffer) const
    {
        return this->io_->read(buffer);
    }

    size_t guest_file::write(const std::span<const std::byte> buffer) const
    {
        return this->io_->write(buffer);
    }

    bool guest_file::flush() const
    {
        return this->io_->flush();
    }

    bool guest_file::seek_to(const int64_t position, const int origin) const
    {
        return this->io_->seek(position, origin);
    }

    int64_t guest_file::tell() const
    {
        return this->io_->tell();
    }

    int64_t guest_file::size() const
    {
        return this->io_->size();
    }

    bool guest_file::resize(const uint64_t size) const
    {
        return this->io_->resize(size);
    }

    std::optional<struct compat_stat> guest_file::stat() const
    {
        if (!this->io_)
        {
            return this->opened_stat_;
        }

        return this->io_->stat();
    }

    std::optional<file_identity> guest_file::get_identity() const
    {
        return this->identity_;
    }

    void guest_file::defer_rename(const windows_path& new_path)
    {
        this->rename_target_ = new_path.lexically_normal();
    }

    void guest_file::set_delete_on_close(const bool delete_on_close)
    {
        this->delete_on_close_ = delete_on_close;
    }

    void guest_file::mark_delete_pending(const bool posix_semantics)
    {
        if (this->state_)
        {
            this->posix_owner_ = this->state_->mark_delete_pending(posix_semantics);
        }
    }

    void guest_file::cancel_delete()
    {
        if (this->state_)
        {
            this->state_->cancel_delete();
        }
    }

    bool guest_file::is_delete_pending() const
    {
        return this->state_ && this->state_->delete_pending;
    }

    bool guest_file::owns_posix_unlink() const
    {
        return this->state_ && this->posix_owner_ != 0 && this->state_->posix_owner == this->posix_owner_;
    }

    void guest_file::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write(this->path_);
        buffer.write(this->mode_);
        buffer.write_optional(this->rename_target_);
        buffer.write(this->delete_on_close_);
        buffer.write(this->is_delete_pending());
        buffer.write(this->owns_posix_unlink());

        const auto has_io = this->io_ != nullptr;
        buffer.write(has_io);

        if (!has_io)
        {
            buffer.write_optional(this->opened_stat_);
            return;
        }

        if (is_write_open_mode(this->mode_) && !this->io_->flush())
        {
            throw std::runtime_error("Failed to flush an open file for serialization");
        }

        const auto position = this->io_->tell();
        if (position < 0)
        {
            throw std::runtime_error("Failed to get an open file position for serialization");
        }

        buffer.write(position);
        buffer.write(snapshot_identity(*this->file_sys_, this->path_, *this->io_));
        const auto backing_path = this->file_sys_->translate(this->path_);
        buffer.write(backing_path ? backing_path->u16string() : std::u16string{});

        const bool preserve_contents = this->file_sys_->is_writable(this->path_) &&
                                       (this->file_sys_->is_copy_on_write_entry(this->path_) || is_write_open_mode(this->mode_) ||
                                        this->delete_on_close_ || this->is_delete_pending() || this->rename_target_);
        buffer.write(preserve_contents);
        if (!preserve_contents)
        {
            return;
        }

        const auto file_size = this->io_->size();
        if (file_size < 0 || static_cast<uint64_t>(file_size) > std::numeric_limits<size_t>::max())
        {
            throw std::runtime_error("Open file is too large to serialize");
        }

        const auto restore_position = utils::finally([this, position] {
            if (!this->io_->seek(position, SEEK_SET))
            {
                std::terminate();
            }
        });
        const auto size = static_cast<size_t>(file_size);
        buffer.write(static_cast<uint64_t>(size));
        buffer.write_chunked(size, [this](const size_t offset, const std::span<std::byte> chunk) {
            if (!this->io_->seek(static_cast<int64_t>(offset), SEEK_SET) || this->io_->read(chunk) != chunk.size())
            {
                throw std::runtime_error("Failed to read an open file for serialization");
            }
        });
    }

    void guest_file::deserialize(utils::buffer_deserializer& buffer)
    {
        this->io_.reset();
        this->identity_.reset();
        this->rename_target_.reset();
        this->delete_on_close_ = false;
        this->state_.reset();
        this->opened_stat_.reset();
        this->posix_owner_ = 0;

        this->file_sys_ = &buffer.read<file_system_wrapper>().get();

        buffer.read(this->path_);
        buffer.read(this->mode_);
        buffer.read_optional(this->rename_target_);
        buffer.read(this->delete_on_close_);

        if (this->delete_on_close_)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with delete-on-close set");
        }

        const auto delete_pending = buffer.read<bool>();
        const auto owns_posix_unlink = buffer.read<bool>();

        this->state_ = this->file_sys_->open_file_state(this->path_);

        if (delete_pending)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a pending delete");

            if (owns_posix_unlink || !this->state_->delete_pending)
            {
                this->mark_delete_pending(owns_posix_unlink);
            }
        }

        if (this->rename_target_)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a pending rename");
            validate_writable_after_restore(*this->file_sys_, *this->rename_target_, "as a pending rename target");
        }

        if (!buffer.read<bool>())
        {
            buffer.read_optional(this->opened_stat_);
            return;
        }

        const auto position = buffer.read<int64_t>();
        const auto identity = buffer.read<file_snapshot_identity>();
        const auto saved_backing_path = std::filesystem::path{buffer.read<std::u16string>()};
        const auto has_preserved_contents = buffer.read<bool>();
        const auto preserved_size = has_preserved_contents ? buffer.read<uint64_t>() : 0;
        if (preserved_size > std::numeric_limits<size_t>::max())
        {
            throw std::runtime_error("Serialized open file is too large to restore");
        }

        if (is_write_open_mode(this->mode_))
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a writable handle");
        }

        auto result = this->file_sys_->open(this->path_, get_reopen_mode(this->mode_));
        const auto current_backing_path = this->file_sys_->translate(this->path_);
        const bool remapped = this->file_sys_->is_explicit_mount(this->path_) ||
                              (!saved_backing_path.empty() && current_backing_path && !current_backing_path->empty() &&
                               saved_backing_path.lexically_normal() != current_backing_path->lexically_normal());
        const auto restored_stat = result.file ? result.file->stat() : std::nullopt;
        const bool backing_matches = restored_stat && identity.matches(*restored_stat);
        const bool restore_contents = !result.file || (!remapped && !backing_matches);

        if (restore_contents && !has_preserved_contents)
        {
            if (!result.file)
            {
                throw std::runtime_error("Failed to reopen file " + this->path_.string() + ": status 0x" +
                                         utils::string::to_hex_number(static_cast<uint32_t>(result.status)));
            }

            throw std::runtime_error("Backing file changed since the snapshot was taken: " + this->path_.string());
        }

        if (restore_contents)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with preserved contents");
            if (const auto parent = this->path_.parent(); !parent.empty())
            {
                (void)this->file_sys_->create_directories(parent);
            }
            result = this->file_sys_->open(this->path_, u"wb");
            if (!result.file)
            {
                throw std::runtime_error("Failed to recreate file " + this->path_.string() + ": status 0x" +
                                         utils::string::to_hex_number(static_cast<uint32_t>(result.status)));
            }

            buffer.read_chunked(static_cast<size_t>(preserved_size), [&result](const size_t, const std::span<const std::byte> chunk) {
                if (result.file->write(chunk) != chunk.size())
                {
                    throw std::runtime_error("Failed to restore serialized open file contents");
                }
            });
            if (!result.file->flush())
            {
                throw std::runtime_error("Failed to flush restored open file contents");
            }
            result = this->file_sys_->open(this->path_, get_reopen_mode(this->mode_));
            if (!result.file)
            {
                throw std::runtime_error("Failed to reopen a restored file");
            }
        }
        else if (has_preserved_contents)
        {
            buffer.read_chunked(static_cast<size_t>(preserved_size), [](const size_t, const std::span<const std::byte>) {});
        }

        if (!result.file->seek(position, SEEK_SET))
        {
            throw std::runtime_error("Failed to seek to serialized file position");
        }

        this->io_ = std::move(result.file);
        this->identity_ = this->file_sys_->get_file_identity(this->path_, *this->io_);
    }

    void guest_file::release()
    {
        this->io_.reset();

        if (this->file_sys_)
        {
            const auto unlink = this->file_sys_->close_file_state(this->path_, this->state_, this->posix_owner_);
            this->state_.reset();

            if (this->delete_on_close_ || unlink)
            {
                (void)this->file_sys_->remove(this->path_);
            }
            else if (this->rename_target_)
            {
                (void)this->file_sys_->rename(this->path_, *this->rename_target_);
            }
        }

        this->rename_target_.reset();
        this->delete_on_close_ = false;
        this->posix_owner_ = 0;
    }

} // namespace sogen
