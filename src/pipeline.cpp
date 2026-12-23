#include "pipeline.h"

#include "option_schema.h"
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

void forward_option(std::vector<std::string> &args, const Options &options,
                    const OptionSpec &spec)
{
    const char *base = reinterpret_cast<const char *>(&options);
    switch (spec.pipeline) {
    case PIPE_NONE:
        return;
    case PIPE_FLAG:
        if (!*reinterpret_cast<const bool *>(base + spec.field))
            return;
        args.push_back(std::string("--") + spec.name);
        return;
    case PIPE_VALUE:
        if (spec.aux != OPTION_NO_AUX) {
            if (!*reinterpret_cast<const bool *>(base + spec.aux))
                return;
        } else if (spec.kind == OPT_FLAG) {
            if (!*reinterpret_cast<const bool *>(base + spec.field))
                return;
        } else if (spec.kind == OPT_STRING || spec.kind == OPT_CHOICE) {
            if (reinterpret_cast<const std::string *>(base + spec.field)
                    ->empty())
                return;
        } else if (spec.kind == OPT_HEX) {
            if (!*reinterpret_cast<const unsigned *>(base + spec.field))
                return;
        } else if (spec.kind == OPT_COUNT) {
            if (!*reinterpret_cast<const int *>(base + spec.field))
                return;
        }
        break;
    case PIPE_ALWAYS:
        break;
    }
    args.push_back(std::string("--") + spec.name);
    switch (spec.kind) {
    case OPT_FLAG:
        break;
    case OPT_STRING:
    case OPT_CHOICE:
    case OPT_SEED:
        args.push_back(*reinterpret_cast<const std::string *>(base +
                                                             spec.field));
        break;
    case OPT_HEX:
        args.push_back(hex_value(
            *reinterpret_cast<const unsigned *>(base + spec.field)));
        break;
    case OPT_COUNT:
        args.push_back(std::to_string(
            *reinterpret_cast<const int *>(base + spec.field)));
        break;
    }
}

}  // namespace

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
    for (unsigned i = 0; i < OPTION_SPEC_COUNT; i++)
        forward_option(args, options, OPTION_SPECS[i]);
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
