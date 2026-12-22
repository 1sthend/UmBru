#pragma once

#include <string>

std::string quote_arg(const std::string &arg);
std::string module_path();
std::string parent_dir(const std::string &path);
bool file_exists(const std::string &path);
int run_process(const std::string &command_line);
