#include "pipeline.h"

#include "process.h"

#include <cstdio>
#include <cstdlib>

namespace {

std::string hex_value(unsigned value)
{
    char text[16];
    std::snprintf(text, sizeof(text), "0x%X", value);
    return text;
}

std::string env_value(const char *name)
{
    char *buffer = nullptr;
    size_t size = 0;
    if (_dupenv_s(&buffer, &size, name) != 0 || buffer == nullptr)
        return std::string();
    std::string value(buffer);
    free(buffer);
    return value;
}

}

std::string find_pipeline_script()
{
    std::string home = env_value("UMBRA_HOME");
    std::string exe_dir = parent_dir(module_path());
    std::string candidates[] = {
        home.empty() ? std::string() : home + "\\tools\\pipeline.py",
        exe_dir + "\\tools\\pipeline.py",
        exe_dir + "\\..\\tools\\pipeline.py",
        std::string(".\\tools\\pipeline.py"),
    };
    for (const std::string &candidate : candidates) {
        if (!candidate.empty() && file_exists(candidate))
            return candidate;
    }
    return std::string();
}

std::vector<std::string> build_pipeline_args(const Options &options,
                                            const std::string &seed)
{
    std::vector<std::string> args;
    std::string python = env_value("UMBRA_PYTHON");
    args.push_back(python.empty() ? "python" : python);
    args.push_back(find_pipeline_script());
    args.push_back(options.input);
    args.push_back(options.output);
    args.push_back("--seed");
    args.push_back(seed);
    args.push_back("--decoys");
    args.push_back(std::to_string(options.decoys));
    args.push_back("--cfg-policy");
    args.push_back(options.cfg_policy);
    if (options.import_protect)
        args.push_back("--import-protect");
    if (options.resource_protect)
        args.push_back("--resource-protect");
    if (options.resource_tree)
        args.push_back("--resource-tree");
    if (options.private_iat)
        args.push_back("--private-iat");
    if (options.lzma)
        args.push_back("--lzma");
    if (!options.stub.empty()) {
        args.push_back("--stub");
        args.push_back(options.stub);
    }
    if (options.have_stub_entry) {
        args.push_back("--stub-entry");
        args.push_back(hex_value(options.stub_entry));
    }
    if (options.have_stub_tls_entry) {
        args.push_back("--stub-tls-entry");
        args.push_back(hex_value(options.stub_tls_entry));
    }
    if (options.have_stub_config) {
        args.push_back("--stub-config");
        args.push_back(hex_value(options.stub_config));
    }
    if (options.allow_tls)
        args.push_back("--allow-tls");
    if (options.integrity)
        args.push_back("--integrity");
    if (options.korean_gate)
        args.push_back("--korean-gate");
    if (options.log_only)
        args.push_back("--log-only");
    if (options.fake_sections) {
        args.push_back("--fake-sections");
        args.push_back(std::to_string(options.fake_sections));
    }
    if (options.guard)
        args.push_back("--guard");
    if (options.keep_crt)
        args.push_back("--keep-crt");
    if (options.scrub_delay)
        args.push_back("--scrub-delay");
    if (options.analyze)
        args.push_back("--analyze");
    if (options.verbose)
        args.push_back("--verbose");
    if (options.dry_run)
        args.push_back("--dry-run");
    return args;
}

std::string build_command_line(const std::vector<std::string> &args)
{
    std::string line;
    for (const std::string &arg : args) {
        if (!line.empty())
            line.push_back(' ');
        line += quote_arg(arg);
    }
    return line;
}
