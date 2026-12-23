#include "options.h"

#include "option_schema.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <vector>

namespace {

bool take_value(int argc, char **argv, int &index, const char *name,
                std::string &value, std::string &error)
{
    if (index + 1 >= argc) {
        error = std::string("missing value for ") + name;
        return false;
    }
    value = argv[++index];
    return true;
}

bool valid_hex_key(const std::string &text)
{
    size_t i = 0;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
        i = 2;
    size_t digits = text.size() - i;
    if (digits == 0 || digits > 64)
        return false;
    for (; i < text.size(); i++) {
        if (!std::isxdigit(static_cast<unsigned char>(text[i])))
            return false;
    }
    return true;
}

bool parse_unsigned(const std::string &text, int base, unsigned &value)
{
    if (text.empty())
        return false;
    const char *begin = text.c_str();
    char *end = nullptr;
    unsigned long long parsed = std::strtoull(begin, &end, base);
    if (end == begin || *end != '\0' || parsed > 0xFFFFFFFFull)
        return false;
    value = static_cast<unsigned>(parsed);
    return true;
}

bool parse_count(const std::string &text, int &value)
{
    unsigned parsed = 0;
    if (!parse_unsigned(text, 10, parsed))
        return false;
    value = static_cast<int>(parsed);
    return true;
}

char *field_ptr(Options &options, std::size_t offset)
{
    return reinterpret_cast<char *>(&options) + offset;
}

bool choice_allowed(const OptionSpec &spec, const std::string &value)
{
    if (!spec.choices)
        return true;
    std::string list = spec.choices;
    size_t start = 0;
    while (start <= list.size()) {
        size_t comma = list.find(',', start);
        std::string item = list.substr(
            start, comma == std::string::npos ? std::string::npos : comma - start);
        if (value == item)
            return true;
        if (comma == std::string::npos)
            break;
        start = comma + 1;
    }
    return false;
}

const OptionSpec *find_spec(const std::string &arg)
{
    if (arg.size() < 3 || arg[0] != '-' || arg[1] != '-')
        return nullptr;
    std::string name = arg.substr(2);
    for (unsigned i = 0; i < OPTION_SPEC_COUNT; i++) {
        if (name == OPTION_SPECS[i].name)
            return &OPTION_SPECS[i];
    }
    return nullptr;
}

}  // namespace

ParseResult parse_options(int argc, char **argv, Options &options,
                          std::string &error)
{
    std::vector<std::string> positional;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h" || arg == "/?")
            return ParseResult::Help;
        const OptionSpec *spec = find_spec(arg);
        if (spec == nullptr) {
            if (!arg.empty() && arg[0] == '-') {
                error = "unknown option: " + arg;
                return ParseResult::Error;
            }
            positional.push_back(arg);
            continue;
        }
        switch (spec->kind) {
        case OPT_FLAG:
            *reinterpret_cast<bool *>(field_ptr(options, spec->field)) = true;
            break;
        case OPT_STRING:
        case OPT_CHOICE: {
            std::string value;
            if (!take_value(argc, argv, i, arg.c_str(), value, error))
                return ParseResult::Error;
            if (!choice_allowed(*spec, value)) {
                error = "invalid --" + std::string(spec->name) +
                        " value: " + value;
                return ParseResult::Error;
            }
            *reinterpret_cast<std::string *>(field_ptr(options,
                                                       spec->field)) = value;
            break;
        }
        case OPT_HEX: {
            std::string value;
            if (!take_value(argc, argv, i, arg.c_str(), value, error))
                return ParseResult::Error;
            unsigned parsed = 0;
            if (!parse_unsigned(value, 16, parsed)) {
                error = "invalid --" + std::string(spec->name) +
                        " value: " + value;
                return ParseResult::Error;
            }
            *reinterpret_cast<unsigned *>(field_ptr(options,
                                                    spec->field)) = parsed;
            if (spec->aux != OPTION_NO_AUX)
                *reinterpret_cast<bool *>(field_ptr(options, spec->aux)) = true;
            break;
        }
        case OPT_SEED: {
            std::string value;
            if (!take_value(argc, argv, i, arg.c_str(), value, error))
                return ParseResult::Error;
            if (!valid_hex_key(value)) {
                error = "invalid --seed value (1..64 hex digits): " + value;
                return ParseResult::Error;
            }
            *reinterpret_cast<std::string *>(field_ptr(options,
                                                       spec->field)) = value;
            if (spec->aux != OPTION_NO_AUX)
                *reinterpret_cast<bool *>(field_ptr(options, spec->aux)) = true;
            break;
        }
        case OPT_COUNT: {
            std::string value;
            if (!take_value(argc, argv, i, arg.c_str(), value, error))
                return ParseResult::Error;
            if (!parse_count(value,
                             *reinterpret_cast<int *>(field_ptr(options,
                                                                spec->field)))) {
                error = "invalid --" + std::string(spec->name) +
                        " value: " + value;
                return ParseResult::Error;
            }
            break;
        }
        }
        if (spec->extra == EXTRA_RESOURCE_PROTECT)
            options.resource_protect = true;
        else if (spec->extra == EXTRA_ALLOW_TLS)
            options.allow_tls = true;
        else if (spec->extra == EXTRA_LOG_ONLY)
            options.log_only = true;
    }
    if (positional.size() > 2) {
        error = "unexpected argument: " + positional[2];
        return ParseResult::Error;
    }
    if (!positional.empty())
        options.input = positional[0];
    if (positional.size() > 1)
        options.output = positional[1];
    return ParseResult::Ok;
}

void print_help(const char *program)
{
    const char *name = program ? program : "umbra.exe";
    const char *slash = std::strrchr(name, '\\');
    if (slash)
        name = slash + 1;
    std::printf("usage: %s <input.exe> <output.exe> [options]\n", name);
    for (int general = 0; general <= 1; general++) {
        std::printf("\n%s:\n", general ? "general" : "protection");
        for (unsigned i = 0; i < OPTION_SPEC_COUNT; i++) {
            const OptionSpec &spec = OPTION_SPECS[i];
            if (static_cast<int>(spec.general) != general)
                continue;
            std::string text = std::string("--") + spec.name;
            if (spec.meta)
                text += std::string(" ") + spec.meta;
            std::printf("  %-24s%s\n", text.c_str(), spec.help);
        }
        if (general)
            std::printf("  %-24s%s\n", "--help", "show this help");
    }
}

std::string describe_options(const Options &options)
{
    std::ostringstream out;
    if (options.import_protect)
        out << "import ";
    if (options.resource_protect)
        out << (options.resource_tree ? "resource-tree " : "resource ");
    if (options.private_iat)
        out << "private-iat ";
    if (options.lzma)
        out << "lzma ";
    if (options.integrity)
        out << "integrity ";
    if (options.korean_gate)
        out << "korean-gate ";
    if (options.enterprise)
        out << "enterprise ";
    if (options.log_only)
        out << "log-only ";
    if (options.guard)
        out << "guard ";
    if (options.keep_crt)
        out << "keep-crt ";
    if (options.scrub_delay)
        out << "scrub-delay ";
    if (options.allow_tls)
        out << "allow-tls ";
    if (options.have_stub_config)
        out << "stub-config=0x" << std::hex << options.stub_config << std::dec
            << " ";
    out << "decoys=" << options.decoys << " cfg=" << options.cfg_policy;
    if (options.fake_sections)
        out << " fake-sections=" << options.fake_sections;
    return out.str();
}
