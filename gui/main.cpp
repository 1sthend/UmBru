#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QProcess>
#include <QStringList>

#include "mainwindow.h"

#ifdef Q_OS_WIN
#include <windows.h>

#include <cstdio>
#endif

namespace {

// `umbra_gui.exe --cli <args>` forwards to umbra.exe (console passthrough).
int runCli(int argc, char **argv)
{
#ifdef Q_OS_WIN
    // Attach to the launching console only when stdout is not already
    // redirected; in that case keep the inherited pipe/file handles.
    HANDLE consoleOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (consoleOut == nullptr || consoleOut == INVALID_HANDLE_VALUE) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            freopen("CONOUT$", "w", stdout);
            freopen("CONOUT$", "w", stderr);
        }
    }
#endif
    QCoreApplication app(argc, argv);
    QStringList args;
    for (int i = 2; i < argc; ++i)
        args << QString::fromLocal8Bit(argv[i]);
    if (args.isEmpty())
        args << QStringLiteral("--help");

    QProcess process;
    process.setProcessChannelMode(QProcess::ForwardedChannels);
    process.start(umbraExecutablePath(), args);
    if (!process.waitForStarted(10000)) {
#ifdef Q_OS_WIN
        fprintf(stderr, "error: could not start umbra.exe\n");
#endif
        return 1;
    }
    process.waitForFinished(-1);
    if (process.exitStatus() != QProcess::NormalExit)
        return 1;
    return process.exitCode();
}

}  // namespace

int main(int argc, char *argv[])
{
#ifdef Q_OS_WIN
    if (argc > 1 && qstrcmp(argv[1], "--cli") == 0)
        return runCli(argc, argv);
#endif

    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Umbra GUI"));
    app.setOrganizationName(QStringLiteral("Umbra"));
    app.setWindowIcon(QIcon(QStringLiteral(":/umbra.ico")));

    MainWindow window;
    window.show();
    return app.exec();
}
