#pragma once

#include "options.h"

#include <string>
#include <vector>

std::string find_pipeline_script();
std::vector<std::string> build_pipeline_args(const Options &options,
                                            const std::string &seed);
std::string build_command_line(const std::vector<std::string> &args);
