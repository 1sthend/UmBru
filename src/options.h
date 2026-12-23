#pragma once

#include <string>

#include "option_defaults.h"

struct Options {
    std::string input;
    std::string output;
    bool import_protect = false;
    bool resource_protect = false;
    bool resource_tree = false;
    bool private_iat = false;
    bool lzma = false;
    int decoys = OPTION_DEFAULT_DECOYS;
    std::string seed;
    bool have_seed = false;
    std::string stub;
    bool have_stub_entry = false;
    unsigned stub_entry = 0;
    bool have_stub_tls_entry = false;
    unsigned stub_tls_entry = 0;
    bool have_stub_config = false;
    unsigned stub_config = 0;
    std::string cfg_policy = OPTION_DEFAULT_CFG_POLICY;
    bool allow_tls = false;
    bool integrity = false;
    bool korean_gate = false;
    bool log_only = false;
    bool enterprise = false;
    int fake_sections = 0;
    bool guard = false;
    bool keep_crt = false;
    bool scrub_delay = false;
    bool analyze = false;
    bool verbose = false;
    bool dry_run = false;
};

enum class ParseResult { Ok, Help, Error };

ParseResult parse_options(int argc, char **argv, Options &options,
                          std::string &error);
void print_help(const char *program);
std::string describe_options(const Options &options);
