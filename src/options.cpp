#include "options.h"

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

const char *kHelp =
    "usage: %s <input.exe> <output.exe> [options]\n"
    "\n"
    "protection:\n"
    "  --import-protect        protect the import table (NXIT)\n"
    "  --resource-protect      protect resources (NXRS)\n"
    "  --resource-tree         protect the whole resource tree (implies --resource-protect)\n"
    "  --private-iat           build a private IAT with per-slot keys\n"
    "  --lzma                  LZMA-compress decoy section payloads\n"
    "  --decoys N              number of decoy sections (default 8)\n"
    "  --seed HEX              master key, 1..64 hex digits (default random)\n"
    "  --stub PATH             stub blob (default build\\stub\\<arch>\\stub.bin)\n"
    "  --stub-entry HEX        entry offset inside the stub blob\n"
    "  --stub-tls-entry HEX    TLS entry offset inside the stub blob\n"
    "  --stub-config HEX       stub config bits (bit0 = enforce, bit1 = region gate)\n"
    "  --cfg-policy POLICY     guard CFG policy: remap, preserve, strict (default remap)\n"
    "  --allow-tls             allow TLS callback chaining\n"
    "  --integrity             build an NXIC integrity table\n"
    "  --korean-gate           refuse to run outside Korea (region gate)\n"
    "  --log-only              keep dynamic checks log-only (default: enforce)\n"
    "  --fake-sections N       add N fake sections\n"
    "  --guard                 arm PAGE_GUARD + VEH on a decoy section\n"
    "  --keep-crt              keep CRT import descriptors\n"
    "  --scrub-delay           scrub delay-load descriptors\n"
    "\n"
    "general:\n"
    "  --analyze               analyze the input before protecting\n"
    "  --verbose               echo every pipeline step\n"
    "  --dry-run               print the resolved pipeline commands and JSON summary\n"
    "  --help                  show this help\n";

}

ParseResult parse_options(int argc, char **argv, Options &options,
                          std::string &error)
{
    std::vector<std::string> positional;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h" || arg == "/?") {
            return ParseResult::Help;
        } else if (arg == "--import-protect") {
            options.import_protect = true;
        } else if (arg == "--resource-protect") {
            options.resource_protect = true;
        } else if (arg == "--resource-tree") {
            options.resource_tree = true;
            options.resource_protect = true;
        } else if (arg == "--private-iat") {
            options.private_iat = true;
        } else if (arg == "--lzma") {
            options.lzma = true;
        } else if (arg == "--decoys") {
            std::string value;
            if (!take_value(argc, argv, i, "--decoys", value, error))
                return ParseResult::Error;
            if (!parse_count(value, options.decoys)) {
                error = "invalid --decoys value: " + value;
                return ParseResult::Error;
            }
        } else if (arg == "--seed") {
            std::string value;
            if (!take_value(argc, argv, i, "--seed", value, error))
                return ParseResult::Error;
            if (!valid_hex_key(value)) {
                error = "invalid --seed value (1..64 hex digits): " + value;
                return ParseResult::Error;
            }
            options.seed = value;
            options.have_seed = true;
        } else if (arg == "--stub") {
            if (!take_value(argc, argv, i, "--stub", options.stub, error))
                return ParseResult::Error;
        } else if (arg == "--stub-entry") {
            std::string value;
            if (!take_value(argc, argv, i, "--stub-entry", value, error))
                return ParseResult::Error;
            if (!parse_unsigned(value, 16, options.stub_entry)) {
                error = "invalid --stub-entry value: " + value;
                return ParseResult::Error;
            }
            options.have_stub_entry = true;
        } else if (arg == "--stub-tls-entry") {
            std::string value;
            if (!take_value(argc, argv, i, "--stub-tls-entry", value, error))
                return ParseResult::Error;
            if (!parse_unsigned(value, 16, options.stub_tls_entry)) {
                error = "invalid --stub-tls-entry value: " + value;
                return ParseResult::Error;
            }
            options.have_stub_tls_entry = true;
            options.allow_tls = true;
        } else if (arg == "--stub-config") {
            std::string value;
            if (!take_value(argc, argv, i, "--stub-config", value, error))
                return ParseResult::Error;
            if (!parse_unsigned(value, 16, options.stub_config)) {
                error = "invalid --stub-config value: " + value;
                return ParseResult::Error;
            }
            options.have_stub_config = true;
        } else if (arg == "--cfg-policy") {
            if (!take_value(argc, argv, i, "--cfg-policy", options.cfg_policy,
                            error))
                return ParseResult::Error;
            if (options.cfg_policy != "remap" &&
                options.cfg_policy != "preserve" &&
                options.cfg_policy != "strict") {
                error = "invalid --cfg-policy value: " + options.cfg_policy;
                return ParseResult::Error;
            }
        } else if (arg == "--allow-tls") {
            options.allow_tls = true;
        } else if (arg == "--integrity") {
            options.integrity = true;
        } else if (arg == "--korean-gate") {
            options.korean_gate = true;
        } else if (arg == "--log-only") {
            options.log_only = true;
        } else if (arg == "--fake-sections") {
            std::string value;
            if (!take_value(argc, argv, i, "--fake-sections", value, error))
                return ParseResult::Error;
            if (!parse_count(value, options.fake_sections)) {
                error = "invalid --fake-sections value: " + value;
                return ParseResult::Error;
            }
        } else if (arg == "--guard") {
            options.guard = true;
        } else if (arg == "--keep-crt") {
            options.keep_crt = true;
        } else if (arg == "--scrub-delay") {
            options.scrub_delay = true;
        } else if (arg == "--analyze") {
            options.analyze = true;
        } else if (arg == "--verbose") {
            options.verbose = true;
        } else if (arg == "--dry-run") {
            options.dry_run = true;
        } else if (!arg.empty() && arg[0] == '-') {
            error = "unknown option: " + arg;
            return ParseResult::Error;
        } else {
            positional.push_back(arg);
        }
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
    std::printf(kHelp, name);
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
