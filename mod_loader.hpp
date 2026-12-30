#pragma once

#include <algorithm>
#include <asm/ptrace.h>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <limits.h>
#include <map>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

struct LoadedMod {
    std::string path;
    uint64_t handle;
};

class ModLoader {
public:
    bool load(const std::string& target, const std::string& path_or_dir, std::string& out_msg) {
        std::ostringstream oss;
        pid_t pid = resolve_target(target);
        if (pid <= 0) {
            out_msg = "[-] Process not found: " + target + "\n";
            return false;
        }

        std::vector<std::string> so_files;
        collect_so_files(path_or_dir, so_files, oss);
        if (so_files.empty()) {
            oss << "[-] No .so files found at: " << path_or_dir << "\n";
            out_msg = oss.str();
            return false;
        }

        uint64_t remote_dlopen = 0, remote_dlclose = 0;
        if (!resolve_libc_dl_funcs(pid, remote_dlopen, remote_dlclose, oss)) {
            out_msg = oss.str();
            return false;
        }

        // Filter out already-loaded mods for this PID
        prune_dead_pids();
        auto& mod_list = loaded_mods_[pid];
        std::vector<std::string> to_load;
        for (const auto& p : so_files) {
            bool already = false;
            for (const auto& m : mod_list) {
                if (m.path == p) {
                    oss << "[=] Already loaded: " << p << " (handle=0x" << std::hex << m.handle << std::dec << ")\n";
                    already = true;
                    break;
                }
            }
            if (!already) to_load.push_back(p);
        }

        if (to_load.empty()) {
            out_msg = oss.str();
            return true;
        }

        auto prev_sigchld = signal(SIGCHLD, SIG_DFL);
        if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) < 0) {
            oss << "[-] PTRACE_ATTACH failed for PID " << pid << ": " << strerror(errno) << "\n";
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        int status = 0;
        if (waitpid(pid, &status, __WALL) < 0) {
            oss << "[-] waitpid after attach failed: " << strerror(errno) << "\n";
            ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        struct user_pt_regs orig_regs {};
        if (!get_regs(pid, orig_regs)) {
            oss << "[-] PTRACE_GETREGSET failed\n";
            ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        int loaded_count = 0;
        for (const auto& so_path : to_load) {
            uint64_t handle = 0;
            if (call_remote_dlopen(pid, orig_regs, remote_dlopen, so_path, handle, oss)) {
                mod_list.push_back({so_path, handle});
                oss << "[+] Loaded " << so_path << " into PID " << pid << " (handle=0x" << std::hex << handle << std::dec << ")\n";
                loaded_count++;
            }
        }

        set_regs(pid, orig_regs);
        ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
        signal(SIGCHLD, prev_sigchld);

        out_msg = oss.str();
        return loaded_count == static_cast<int>(to_load.size());
    }

    bool unload(const std::string& target, const std::string& query, std::string& out_msg) {
        std::ostringstream oss;
        prune_dead_pids();
        pid_t pid = resolve_target(target);
        if (pid <= 0) {
            out_msg = "[-] Process not found: " + target + "\n";
            return false;
        }

        auto it = loaded_mods_.find(pid);
        if (it == loaded_mods_.end() || it->second.empty()) {
            out_msg = "[-] No mods tracked for PID " + std::to_string(pid) + "\n";
            return false;
        }

        auto& mod_list = it->second;
        std::vector<size_t> indices;
        if (query == "all" || query == "*") {
            for (size_t i = mod_list.size(); i-- > 0;) indices.push_back(i);
        } else {
            for (size_t i = mod_list.size(); i-- > 0;) {
                const auto& p = mod_list[i].path;
                std::string base = basename_of(p);
                if (p == query || base == query) {
                    indices.push_back(i);
                }
            }
        }

        if (indices.empty()) {
            out_msg = "[-] No matching loaded mod '" + query + "' for PID " + std::to_string(pid) + "\n";
            return false;
        }

        uint64_t remote_dlopen = 0, remote_dlclose = 0;
        if (!resolve_libc_dl_funcs(pid, remote_dlopen, remote_dlclose, oss) || remote_dlclose == 0) {
            oss << "[-] Could not resolve __libc_dlclose\n";
            out_msg = oss.str();
            return false;
        }

        auto prev_sigchld = signal(SIGCHLD, SIG_DFL);
        if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) < 0) {
            oss << "[-] PTRACE_ATTACH failed: " << strerror(errno) << "\n";
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        int status = 0;
        if (waitpid(pid, &status, __WALL) < 0) {
            oss << "[-] waitpid after attach failed: " << strerror(errno) << "\n";
            ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        struct user_pt_regs orig_regs {};
        if (!get_regs(pid, orig_regs)) {
            oss << "[-] PTRACE_GETREGSET failed\n";
            ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            signal(SIGCHLD, prev_sigchld);
            out_msg = oss.str();
            return false;
        }

        int unloaded = 0;
        for (size_t idx : indices) {
            LoadedMod m = mod_list[idx];
            uint64_t ret = 0;
            if (call_remote_fn(pid, orig_regs, remote_dlclose, m.handle, 0, ret, oss)) {
                oss << "[+] Unloaded " << m.path << " (ret=" << static_cast<int64_t>(ret) << ")\n";
                mod_list.erase(mod_list.begin() + idx);
                unloaded++;
            }
        }

        set_regs(pid, orig_regs);
        ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
        signal(SIGCHLD, prev_sigchld);

        if (mod_list.empty()) loaded_mods_.erase(it);
        out_msg = oss.str();
        return unloaded == static_cast<int>(indices.size());
    }

    std::string list(const std::string& target) {
        prune_dead_pids();
        std::ostringstream oss;

        if (!target.empty()) {
            pid_t pid = resolve_target(target);
            if (pid <= 0) {
                return "[-] Process not found: " + target + "\n";
            }
            auto it = loaded_mods_.find(pid);
            if (it == loaded_mods_.end() || it->second.empty()) {
                return "No loaded mods for " + target + " (PID " + std::to_string(pid) + ").\n";
            }
            oss << "Loaded mods for " << proc_name(pid) << " (PID " << pid << "):\n";
            for (const auto& m : it->second) {
                oss << "  - " << m.path << " (handle=0x" << std::hex << m.handle << std::dec << ")\n";
            }
            return oss.str();
        }

        if (loaded_mods_.empty()) {
            return "No loaded mods tracked.\n";
        }
        for (const auto& kv : loaded_mods_) {
            oss << proc_name(kv.first) << " (PID " << kv.first << "):\n";
            for (const auto& m : kv.second) {
                oss << "  - " << m.path << " (handle=0x" << std::hex << m.handle << std::dec << ")\n";
            }
        }
        return oss.str();
    }

private:
    std::map<pid_t, std::vector<LoadedMod>> loaded_mods_;

    static std::string basename_of(const std::string& p) {
        size_t pos = p.find_last_of('/');
        return (pos == std::string::npos) ? p : p.substr(pos + 1);
    }

    static std::string proc_name(pid_t pid) {
        std::ifstream f("/proc/" + std::to_string(pid) + "/comm");
        std::string name;
        if (std::getline(f, name)) return name;
        return "?";
    }

    void prune_dead_pids() {
        for (auto it = loaded_mods_.begin(); it != loaded_mods_.end();) {
            std::string proc_dir = "/proc/" + std::to_string(it->first);
            struct stat st {};
            if (stat(proc_dir.c_str(), &st) != 0) {
                it = loaded_mods_.erase(it);
            } else {
                ++it;
            }
        }
    }

    static pid_t resolve_target(const std::string& target) {
        if (target.empty()) return -1;
        bool all_digits = true;
        for (char c : target) {
            if (!isdigit(static_cast<unsigned char>(c))) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            pid_t pid = std::stoi(target);
            struct stat st {};
            std::string p = "/proc/" + std::to_string(pid);
            return (stat(p.c_str(), &st) == 0) ? pid : -1;
        }

        DIR* dir = opendir("/proc");
        if (!dir) return -1;
        struct dirent* ent;
        while ((ent = readdir(dir)) != nullptr) {
            if (!isdigit(static_cast<unsigned char>(ent->d_name[0]))) continue;
            pid_t pid = std::stoi(ent->d_name);
            std::ifstream comm(std::string("/proc/") + ent->d_name + "/comm");
            std::string name;
            if (std::getline(comm, name) && name == target) {
                closedir(dir);
                return pid;
            }
        }
        closedir(dir);
        return -1;
    }

    static void collect_so_files(const std::string& arg, std::vector<std::string>& out, std::ostringstream& oss) {
        struct stat st {};
        if (stat(arg.c_str(), &st) != 0) {
            oss << "[-] Cannot access " << arg << ": " << strerror(errno) << "\n";
            return;
        }
        if (S_ISDIR(st.st_mode)) {
            DIR* dir = opendir(arg.c_str());
            if (!dir) return;
            std::vector<std::string> entries;
            struct dirent* ent;
            while ((ent = readdir(dir)) != nullptr) {
                std::string name = ent->d_name;
                if (name.size() > 3 && name.substr(name.size() - 3) == ".so") {
                    entries.push_back(arg + "/" + name);
                }
            }
            closedir(dir);
            std::sort(entries.begin(), entries.end());
            for (const auto& p : entries) {
                char resolved[PATH_MAX];
                if (realpath(p.c_str(), resolved)) out.emplace_back(resolved);
            }
        } else {
            char resolved[PATH_MAX];
            if (realpath(arg.c_str(), resolved)) out.emplace_back(resolved);
        }
    }

    static bool find_mapped_module(pid_t pid, const std::string& substr, uint64_t& base_out, std::string& path_out) {
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        std::string line;
        while (std::getline(maps, line)) {
            if (line.find(substr) == std::string::npos) continue;
            uint64_t start = 0, end = 0, offset = 0;
            char perms[8] = {};
            unsigned long dm = 0, dn = 0, ino = 0;
            char path[PATH_MAX] = {};
            int n = sscanf(line.c_str(), "%lx-%lx %7s %lx %lx:%lx %lu %4095[^\n]",
                           &start, &end, perms, &offset, &dm, &dn, &ino, path);
            if (n >= 8 && perms[2] == 'x') {
                base_out = start - offset;
                path_out = path;
                return true;
            }
        }
        return false;
    }

    static uint64_t find_elf_symbol_offset(const std::string& elf_path, const std::string& sym_name) {
        int fd = open(elf_path.c_str(), O_RDONLY);
        if (fd < 0) return 0;
        struct stat st {};
        if (fstat(fd, &st) < 0 || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
            close(fd);
            return 0;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
        ssize_t rd = read(fd, buf.data(), buf.size());
        close(fd);
        if (rd != st.st_size) return 0;

        const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(buf.data());
        if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) return 0;

        uint64_t min_vaddr = UINT64_MAX;
        if (ehdr->e_phoff && ehdr->e_phnum) {
            const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(buf.data() + ehdr->e_phoff);
            for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
                if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr) min_vaddr = phdrs[i].p_vaddr;
            }
        }
        if (min_vaddr == UINT64_MAX) min_vaddr = 0;

        if (ehdr->e_shoff && ehdr->e_shnum) {
            const auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(buf.data() + ehdr->e_shoff);
            for (uint16_t i = 0; i < ehdr->e_shnum; i++) {
                if (shdrs[i].sh_type != SHT_DYNSYM && shdrs[i].sh_type != SHT_SYMTAB) continue;
                if (shdrs[i].sh_link >= ehdr->e_shnum) continue;
                const auto& strsh = shdrs[shdrs[i].sh_link];
                if (shdrs[i].sh_offset + shdrs[i].sh_size > buf.size() ||
                    strsh.sh_offset + strsh.sh_size > buf.size()) continue;

                const auto* syms = reinterpret_cast<const Elf64_Sym*>(buf.data() + shdrs[i].sh_offset);
                size_t count = shdrs[i].sh_size / sizeof(Elf64_Sym);
                const char* strtab = reinterpret_cast<const char*>(buf.data() + strsh.sh_offset);
                for (size_t j = 0; j < count; j++) {
                    if (syms[j].st_value == 0 || syms[j].st_name >= strsh.sh_size) continue;
                    if (sym_name == (strtab + syms[j].st_name)) {
                        return syms[j].st_value - min_vaddr;
                    }
                }
            }
        }
        return 0;
    }

    static bool resolve_libc_dl_funcs(pid_t pid, uint64_t& dlopen_addr, uint64_t& dlclose_addr, std::ostringstream& oss) {
        uint64_t libc_base = 0;
        std::string libc_path;
        if (!find_mapped_module(pid, "/libc-", libc_base, libc_path) &&
            !find_mapped_module(pid, "/libc.so", libc_base, libc_path)) {
            oss << "[-] Could not locate libc in PID " << pid << "\n";
            return false;
        }
        uint64_t off_open = find_elf_symbol_offset(libc_path, "__libc_dlopen_mode");
        uint64_t off_close = find_elf_symbol_offset(libc_path, "__libc_dlclose");
        if (off_open == 0) {
            oss << "[-] Could not resolve __libc_dlopen_mode in " << libc_path << "\n";
            return false;
        }
        dlopen_addr = libc_base + off_open;
        dlclose_addr = off_close ? (libc_base + off_close) : 0;
        return true;
    }

    static bool write_remote_mem(pid_t pid, uint64_t addr, const void* data, size_t len) {
        std::string mem_path = "/proc/" + std::to_string(pid) + "/mem";
        int fd = open(mem_path.c_str(), O_RDWR);
        if (fd < 0) return false;
        ssize_t n = pwrite(fd, data, len, static_cast<off_t>(addr));
        close(fd);
        return n == static_cast<ssize_t>(len);
    }

    static bool get_regs(pid_t pid, struct user_pt_regs& regs) {
        struct iovec iov { &regs, sizeof(regs) };
        return ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
    }

    static bool set_regs(pid_t pid, const struct user_pt_regs& regs) {
        struct user_pt_regs copy = regs;
        struct iovec iov { &copy, sizeof(copy) };
        return ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
    }

    static bool call_remote_fn(pid_t pid, const struct user_pt_regs& orig_regs, uint64_t fn_addr,
                               uint64_t arg0, uint64_t arg1, uint64_t& ret_out, std::ostringstream& oss,
                               uint64_t sp_override = 0) {
        int no_syscall = -1;
        struct iovec sc_iov { &no_syscall, sizeof(no_syscall) };
        ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void*>(NT_ARM_SYSTEM_CALL), &sc_iov);

        struct user_pt_regs regs = orig_regs;
        regs.sp = sp_override ? sp_override : ((orig_regs.sp - 256) & ~15ULL);
        regs.pc = fn_addr;
        regs.regs[0] = arg0;
        regs.regs[1] = arg1;
        regs.regs[30] = 0;

        if (!set_regs(pid, regs)) {
            oss << "[-] PTRACE_SETREGSET failed\n";
            return false;
        }
        if (ptrace(PTRACE_CONT, pid, nullptr, nullptr) < 0) {
            oss << "[-] PTRACE_CONT failed: " << strerror(errno) << "\n";
            return false;
        }

        while (true) {
            int status = 0;
            if (waitpid(pid, &status, __WALL) < 0) {
                oss << "[-] waitpid failed: " << strerror(errno) << "\n";
                return false;
            }
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                oss << "[-] Target process died during remote call\n";
                return false;
            }
            if (WIFSTOPPED(status)) {
                int sig = WSTOPSIG(status);
                struct user_pt_regs cur {};
                if (!get_regs(pid, cur)) return false;

                if (sig == SIGSEGV && cur.pc == 0) {
                    ret_out = cur.regs[0];
                    return true;
                }
                if (sig == SIGSEGV || sig == SIGILL || sig == SIGBUS || sig == SIGABRT) {
                    oss << "[-] Remote crash sig=" << sig << " pc=0x" << std::hex << cur.pc
                        << " lr=0x" << cur.regs[30] << std::dec << "\n";
                    return false;
                }
                if (ptrace(PTRACE_CONT, pid, nullptr, reinterpret_cast<void*>(static_cast<uintptr_t>(sig))) < 0) {
                    oss << "[-] PTRACE_CONT forward failed\n";
                    return false;
                }
            }
        }
    }

    static bool call_remote_dlopen(pid_t pid, const struct user_pt_regs& orig_regs, uint64_t remote_dlopen,
                                   const std::string& so_path, uint64_t& handle_out, std::ostringstream& oss) {
        size_t path_len = so_path.size() + 1;
        uint64_t remote_path = (orig_regs.sp - 256 - path_len) & ~15ULL;
        uint64_t new_sp = (remote_path - 64) & ~15ULL;

        if (!write_remote_mem(pid, remote_path, so_path.c_str(), path_len)) {
            oss << "[-] Failed writing path to remote stack\n";
            return false;
        }

        uint64_t ret = 0;
        if (!call_remote_fn(pid, orig_regs, remote_dlopen, remote_path, RTLD_NOW, ret, oss, new_sp)) {
            return false;
        }
        if (ret == 0) {
            oss << "[-] __libc_dlopen_mode returned NULL for " << so_path << "\n";
            return false;
        }
        handle_out = ret;
        return true;
    }
};
