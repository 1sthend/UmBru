#include "options.h"
#include "pipeline.h"
#include "process.h"

#include <cstdio>
#include <iostream>
#include <random>
#include <string>

namespace {

std::string random_seed()
{
    static const char digits[] = "0123456789ABCDEF";
    std::random_device rd;
    std::string out;
    out.reserve(64);
    for (int word = 0; word < 8; word++) {
        unsigned value = rd();
        for (int nibble = 0; nibble < 8; nibble++)
            out.push_back(digits[(value >> (nibble * 4)) & 0xF]);
    }
    return out;
}

}  // namespace

int main(int argc, char **argv)
{
    Options options;
    std::string error;
    ParseResult result = parse_options(argc, argv, options, error);
    if (result == ParseResult::Help) {
        print_help(argv[0]);
        return 0;
    }
    if (result == ParseResult::Error) {
        std::cerr << "error: " << error << "\n\n";
        print_help(argv[0]);
        return 1;
    }
    if (options.input.empty() || options.output.empty()) {
        std::cerr << "error: input and output are required\n\n";
        print_help(argv[0]);
        return 1;
    }
    if (!file_exists(options.input)) {
        std::cerr << "error: input not found: " << options.input << "\n";
        return 1;
    }

    std::string seed = options.have_seed ? options.seed : random_seed();

    std::cout << "Umbra Console v1.0" << std::endl;
    std::cout << std::endl;
    std::cout << "input : " << options.input << std::endl;
    std::cout << "output: " << options.output << std::endl;
    std::cout << "seed  : 0x" << seed << std::endl;
    std::cout << "mode  : " << describe_options(options) << std::endl;
    std::cout << std::endl;

    std::string script = find_pipeline_script();
    if (script.empty()) {
        std::cerr << "error: tools\\pipeline.py not found "
                     "(set UMBRA_HOME to the project root)\n";
        return 1;
    }

    std::vector<std::string> args = build_pipeline_args(options, seed);
    std::string command = build_command_line(args);
    if (options.verbose)
        std::cout << command << std::endl;

    int code = run_process(command);
    if (code < 0) {
        std::cerr << "error: failed to start the pipeline" << std::endl;
        return 1;
    }
    if (code == 0) {
        std::cout << std::endl << "done." << std::endl;
    } else {
        std::cerr << std::endl << "failed (exit " << code << ")." << std::endl;
    }
    return code;
}
