#include "options.h"
#include "pipeline.h"
#include "process.h"

#include <cstdio>
#include <iostream>
#include <random>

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

    unsigned seed = options.have_seed ? options.seed : std::random_device{}();

    std::cout << "Umbra Console v1.0" << std::endl;
    std::cout << std::endl;
    std::cout << "input : " << options.input << std::endl;
    std::cout << "output: " << options.output << std::endl;
    std::cout << "seed  : ";
    std::printf("0x%08X\n", seed);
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
