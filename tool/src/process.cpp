#include "process.h"

#include <windows.h>

#include <vector>

std::string quote_arg(const std::string &arg)
{
    if (!arg.empty() && arg.find_first_of(" \t\"") == std::string::npos)
        return arg;
    std::string out = "\"";
    size_t slashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            slashes++;
            continue;
        }
        if (c == '"') {
            out.append(slashes * 2 + 1, '\\');
            out.push_back('"');
        } else {
            out.append(slashes, '\\');
            out.push_back(c);
        }
        slashes = 0;
    }
    out.append(slashes * 2, '\\');
    out.push_back('"');
    return out;
}

std::string module_path()
{
    std::vector<char> buffer(MAX_PATH);
    for (;;) {
        DWORD size = GetModuleFileNameA(nullptr, buffer.data(),
                                        static_cast<DWORD>(buffer.size()));
        if (size == 0)
            return std::string();
        if (size < buffer.size())
            return std::string(buffer.data(), size);
        buffer.resize(buffer.size() * 2);
    }
}

std::string parent_dir(const std::string &path)
{
    size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos)
        return std::string(".");
    return path.substr(0, pos);
}

bool file_exists(const std::string &path)
{
    DWORD attributes = GetFileAttributesA(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

int run_process(const std::string &command_line)
{
    std::vector<char> mutable_line(command_line.begin(), command_line.end());
    mutable_line.push_back('\0');
    STARTUPINFOA startup;
    PROCESS_INFORMATION info;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&info, sizeof(info));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(nullptr, mutable_line.data(), nullptr, nullptr, TRUE,
                        0, nullptr, nullptr, &startup, &info)) {
        return -1;
    }
    WaitForSingleObject(info.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(info.hProcess, &code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
    return static_cast<int>(code);
}
