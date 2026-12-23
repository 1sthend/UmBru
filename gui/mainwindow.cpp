#include "mainwindow.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QFrame>
#include <QIcon>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QScrollArea>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTextCursor>
#include <QVBoxLayout>

namespace {

struct FlagInfo {
    const char *name;
    const char *label;
    const char *tip;
};

const FlagInfo kFlags[] = {
    {"import-protect", "Import protect", "protect the import table (NXIT)"},
    {"resource-protect", "Resource protect", "protect resources (NXRS)"},
    {"resource-tree", "Resource tree",
     "protect the whole resource tree (implies --resource-protect)"},
    {"private-iat", "Private IAT", "build a private IAT with per-slot keys"},
    {"lzma", "LZMA decoys", "LZMA-compress decoy section payloads"},
    {"allow-tls", "Allow TLS", "allow TLS callback chaining"},
    {"integrity", "Integrity (NXIC)", "build an NXIC integrity table"},
    {"korean-gate", "Korean gate",
     "refuse to run outside Korea (region gate)"},
    {"log-only", "Log only", "keep dynamic checks log-only (default: enforce)"},
    {"enterprise", "Enterprise",
     "enterprise-safe profile (implies --log-only)"},
    {"guard", "Guard + VEH",
     "arm PAGE_GUARD + VEH on decoy, OEP and IAT pages"},
    {"keep-crt", "Keep CRT", "keep CRT import descriptors"},
    {"scrub-delay", "Scrub delay-load", "scrub delay-load descriptors"},
    {"analyze", "Analyze", "analyze the input before protecting"},
    {"verbose", "Verbose", "echo every pipeline step"},
    {"dry-run", "Dry run", "print commands and a JSON summary"},
};

QStringList splitArguments(const QString &text)
{
    QStringList out;
    QString current;
    bool quoted = false;
    bool started = false;
    for (const QChar &c : text) {
        if (c == QLatin1Char('"')) {
            quoted = !quoted;
            started = true;
        } else if (c.isSpace() && !quoted) {
            if (started) {
                out << current;
                current.clear();
                started = false;
            }
        } else {
            current += c;
            started = true;
        }
    }
    if (started)
        out << current;
    return out;
}

QLineEdit *hexEdit(const QString &placeholder)
{
    QLineEdit *edit = new QLineEdit;
    edit->setPlaceholderText(placeholder);
    edit->setValidator(new QRegularExpressionValidator(
        QRegularExpression(QStringLiteral("(0[xX])?[0-9A-Fa-f]*")), edit));
    return edit;
}

}  // namespace

QString umbraExecutablePath()
{
    const QString appDir = QCoreApplication::applicationDirPath();
    QStringList candidates;
    candidates << appDir + QStringLiteral("/umbra.exe");
    candidates << appDir + QStringLiteral("/../build/umbra.exe");
    const QString home =
        QString::fromLocal8Bit(qgetenv("UMBRA_HOME"));
    if (!home.isEmpty())
        candidates << home + QStringLiteral("/build/umbra.exe");
    for (const QString &candidate : candidates) {
        if (QFileInfo(candidate).isFile())
            return QDir::cleanPath(candidate);
    }
    const QString onPath = QStandardPaths::findExecutable(
        QStringLiteral("umbra.exe"));
    return onPath.isEmpty() ? QStringLiteral("umbra.exe") : onPath;
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("Umbra GUI"));
    setWindowIcon(QIcon(QStringLiteral(":/umbra.ico")));

    QWidget *central = new QWidget(this);
    QVBoxLayout *layout = new QVBoxLayout(central);

    // Input / output paths.
    QGroupBox *paths = new QGroupBox(QStringLiteral("Files"), central);
    QGridLayout *pathGrid = new QGridLayout(paths);
    m_inputEdit = new QLineEdit(paths);
    m_inputEdit->setPlaceholderText(QStringLiteral("input .exe / .dll"));
    QPushButton *inputBrowse = new QPushButton(QStringLiteral("Browse..."),
                                              paths);
    m_outputEdit = new QLineEdit(paths);
    m_outputEdit->setPlaceholderText(QStringLiteral("output executable"));
    QPushButton *outputBrowse = new QPushButton(QStringLiteral("Browse..."),
                                               paths);
    pathGrid->addWidget(new QLabel(QStringLiteral("Input"), paths), 0, 0);
    pathGrid->addWidget(m_inputEdit, 0, 1);
    pathGrid->addWidget(inputBrowse, 0, 2);
    pathGrid->addWidget(new QLabel(QStringLiteral("Output"), paths), 1, 0);
    pathGrid->addWidget(m_outputEdit, 1, 1);
    pathGrid->addWidget(outputBrowse, 1, 2);
    layout->addWidget(paths);

    // All CLI options.
    QGroupBox *options = new QGroupBox(QStringLiteral("Options"), central);
    QVBoxLayout *optionsLayout = new QVBoxLayout(options);
    QWidget *optionsBody = buildOptionsGroup();
    QScrollArea *scroll = new QScrollArea(options);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidget(optionsBody);
    optionsLayout->addWidget(scroll);
    options->setMaximumHeight(360);
    layout->addWidget(options);

    // Extra raw arguments.
    QHBoxLayout *extra = new QHBoxLayout;
    extra->addWidget(new QLabel(QStringLiteral("Extra args"), central));
    m_extraArgsEdit = new QLineEdit(central);
    m_extraArgsEdit->setPlaceholderText(
        QStringLiteral("appended verbatim, e.g. --decoys 2 --stub path\\stub.bin"));
    extra->addWidget(m_extraArgsEdit, 1);
    layout->addLayout(extra);

    // Run / Cancel.
    QHBoxLayout *buttons = new QHBoxLayout;
    m_runButton = new QPushButton(QStringLiteral("Run"), central);
    m_runButton->setDefault(true);
    m_cancelButton = new QPushButton(QStringLiteral("Cancel"), central);
    m_cancelButton->setEnabled(false);
    buttons->addStretch(1);
    buttons->addWidget(m_runButton);
    buttons->addWidget(m_cancelButton);
    layout->addLayout(buttons);

    // Log.
    m_logView = new QPlainTextEdit(central);
    m_logView->setReadOnly(true);
    m_logView->setMaximumBlockCount(20000);
    m_logView->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_logView->setPlaceholderText(QStringLiteral("umbra.exe output"));
    layout->addWidget(m_logView, 1);

    setCentralWidget(central);
    resize(860, 760);

    connect(inputBrowse, &QPushButton::clicked, this, &MainWindow::browseInput);
    connect(outputBrowse, &QPushButton::clicked, this,
            &MainWindow::browseOutput);
    connect(m_runButton, &QPushButton::clicked, this,
            &MainWindow::runProtection);
    connect(m_cancelButton, &QPushButton::clicked, this,
            &MainWindow::cancelProtection);
    connect(&m_process, &QProcess::readyReadStandardOutput, this,
            &MainWindow::onReadyReadStdout);
    connect(&m_process, &QProcess::readyReadStandardError, this,
            &MainWindow::onReadyReadStderr);
    connect(&m_process,
            static_cast<void (QProcess::*)(int, QProcess::ExitStatus)>(
                &QProcess::finished),
            this, &MainWindow::onFinished);
    connect(&m_process, &QProcess::errorOccurred, this, &MainWindow::onError);
}

QCheckBox *MainWindow::addFlag(QGridLayout *grid, int row, int column,
                               const QString &name, const QString &label,
                               const QString &tip)
{
    QCheckBox *box = new QCheckBox(label);
    box->setToolTip(tip);
    m_flagBoxes.insert(name, box);
    grid->addWidget(box, row, column);
    return box;
}

QWidget *MainWindow::buildOptionsGroup()
{
    QWidget *body = new QWidget;
    QVBoxLayout *layout = new QVBoxLayout(body);

    QGridLayout *flagGrid = new QGridLayout;
    const int columns = 3;
    for (int i = 0; i < int(sizeof(kFlags) / sizeof(kFlags[0])); ++i) {
        const FlagInfo &info = kFlags[i];
        addFlag(flagGrid, i / columns, i % columns,
                QString::fromLatin1(info.name),
                QString::fromLatin1(info.label),
                QString::fromLatin1(info.tip));
    }
    layout->addLayout(flagGrid);

    QFormLayout *values = new QFormLayout;
    m_decoysSpin = new QSpinBox;
    m_decoysSpin->setRange(0, 100000);
    m_decoysSpin->setValue(8);
    m_decoysSpin->setToolTip("decoy sections (default 8)");
    values->addRow(QStringLiteral("Decoys"), m_decoysSpin);

    m_fakeSectionsSpin = new QSpinBox;
    m_fakeSectionsSpin->setRange(0, 100000);
    m_fakeSectionsSpin->setToolTip("add N fake sections (0 = off)");
    values->addRow(QStringLiteral("Fake sections"), m_fakeSectionsSpin);

    m_cfgPolicyCombo = new QComboBox;
    m_cfgPolicyCombo->addItems(QStringList() << QStringLiteral("remap")
                                            << QStringLiteral("preserve")
                                            << QStringLiteral("strict"));
    m_cfgPolicyCombo->setToolTip(
        QStringLiteral("guard CFG policy (default remap)"));
    values->addRow(QStringLiteral("CFG policy"), m_cfgPolicyCombo);

    m_seedEdit = hexEdit(QStringLiteral("1..64 hex digits, empty = random"));
    values->addRow(QStringLiteral("Seed"), m_seedEdit);

    QWidget *stubRow = new QWidget;
    QHBoxLayout *stubLayout = new QHBoxLayout(stubRow);
    stubLayout->setContentsMargins(0, 0, 0, 0);
    m_stubEdit = new QLineEdit;
    m_stubEdit->setPlaceholderText(
        QStringLiteral("default: build\\stub\\<arch>\\stub.bin"));
    QPushButton *stubBrowse = new QPushButton(QStringLiteral("Browse..."));
    stubLayout->addWidget(m_stubEdit, 1);
    stubLayout->addWidget(stubBrowse);
    values->addRow(QStringLiteral("Stub blob"), stubRow);
    connect(stubBrowse, &QPushButton::clicked, this, &MainWindow::browseStub);

    m_stubEntryEdit = hexEdit(QStringLiteral("entry offset, empty = stub_meta"));
    values->addRow(QStringLiteral("Stub entry"), m_stubEntryEdit);

    m_stubTlsEntryEdit = hexEdit(
        QStringLiteral("TLS entry offset (implies --allow-tls)"));
    values->addRow(QStringLiteral("Stub TLS entry"), m_stubTlsEntryEdit);

    m_stubConfigEdit = hexEdit(QStringLiteral("config bits, empty = default"));
    values->addRow(QStringLiteral("Stub config"), m_stubConfigEdit);

    layout->addLayout(values);
    layout->addStretch(1);
    return body;
}

void MainWindow::browseInput()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Select input binary"), QString(),
        QStringLiteral("Executables (*.exe *.dll);;All files (*.*)"));
    if (path.isEmpty())
        return;
    m_inputEdit->setText(QDir::toNativeSeparators(path));
    if (m_outputEdit->text().isEmpty()) {
        const QFileInfo info(path);
        m_outputEdit->setText(QDir::toNativeSeparators(
            info.absolutePath() + QStringLiteral("/") + info.completeBaseName() +
            QStringLiteral("_protected.") + info.suffix()));
    }
}

void MainWindow::browseOutput()
{
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Select output binary"),
        m_outputEdit->text(), QStringLiteral("Executables (*.exe *.dll)"));
    if (!path.isEmpty())
        m_outputEdit->setText(QDir::toNativeSeparators(path));
}

void MainWindow::browseStub()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Select stub blob"), QString(),
        QStringLiteral("Stub blob (*.bin);;All files (*.*)"));
    if (!path.isEmpty())
        m_stubEdit->setText(QDir::toNativeSeparators(path));
}

QStringList MainWindow::buildArguments() const
{
    QStringList args;
    args << m_inputEdit->text().trimmed();
    args << m_outputEdit->text().trimmed();

    for (int i = 0; i < int(sizeof(kFlags) / sizeof(kFlags[0])); ++i) {
        const QString name = QString::fromLatin1(kFlags[i].name);
        QCheckBox *box = m_flagBoxes.value(name);
        if (box && box->isChecked())
            args << QStringLiteral("--") + name;
    }

    args << QStringLiteral("--decoys")
         << QString::number(m_decoysSpin->value());
    args << QStringLiteral("--cfg-policy") << m_cfgPolicyCombo->currentText();
    if (m_fakeSectionsSpin->value() > 0)
        args << QStringLiteral("--fake-sections")
             << QString::number(m_fakeSectionsSpin->value());
    if (!m_seedEdit->text().trimmed().isEmpty())
        args << QStringLiteral("--seed") << m_seedEdit->text().trimmed();
    if (!m_stubEdit->text().trimmed().isEmpty())
        args << QStringLiteral("--stub") << m_stubEdit->text().trimmed();
    if (!m_stubEntryEdit->text().trimmed().isEmpty())
        args << QStringLiteral("--stub-entry")
             << m_stubEntryEdit->text().trimmed();
    if (!m_stubTlsEntryEdit->text().trimmed().isEmpty())
        args << QStringLiteral("--stub-tls-entry")
             << m_stubTlsEntryEdit->text().trimmed();
    if (!m_stubConfigEdit->text().trimmed().isEmpty())
        args << QStringLiteral("--stub-config")
             << m_stubConfigEdit->text().trimmed();

    args << splitArguments(m_extraArgsEdit->text());
    return args;
}

void MainWindow::runProtection()
{
    if (m_process.state() != QProcess::NotRunning)
        return;
    const QString input = m_inputEdit->text().trimmed();
    const QString output = m_outputEdit->text().trimmed();
    if (input.isEmpty() || output.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Umbra"),
                             QStringLiteral("Input and output are required."));
        return;
    }
    if (!QFileInfo(input).isFile()) {
        QMessageBox::warning(this, QStringLiteral("Umbra"),
                             QStringLiteral("Input not found: ") + input);
        return;
    }
    const QString umbra = umbraExecutablePath();
    if (!QFileInfo(umbra).isFile()) {
        QMessageBox::warning(
            this, QStringLiteral("Umbra"),
            QStringLiteral("umbra.exe not found. Build it with build.py or set "
                           "UMBRA_HOME."));
        return;
    }

    const QStringList args = buildArguments();
    appendLog(QStringLiteral("\n> ") + QDir::toNativeSeparators(umbra) +
              QLatin1Char(' ') + args.join(QLatin1Char(' ')) +
              QLatin1Char('\n'));
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("1"));
    m_process.setProcessEnvironment(env);
    m_process.setWorkingDirectory(QFileInfo(umbra).absolutePath());
    m_process.start(umbra, args);
    if (!m_process.waitForStarted(5000)) {
        appendLog(QStringLiteral("[error] could not start umbra.exe\n"));
        return;
    }
    setRunning(true);
}

void MainWindow::cancelProtection()
{
    if (m_process.state() == QProcess::NotRunning)
        return;
    appendLog(QStringLiteral("\n[cancelling]\n"));
    m_process.kill();
}

void MainWindow::setRunning(bool running)
{
    m_runButton->setEnabled(!running);
    m_cancelButton->setEnabled(running);
}

void MainWindow::onReadyReadStdout()
{
    appendLog(QString::fromLocal8Bit(m_process.readAllStandardOutput()));
}

void MainWindow::onReadyReadStderr()
{
    appendLog(QString::fromLocal8Bit(m_process.readAllStandardError()));
}

void MainWindow::onFinished(int exitCode, QProcess::ExitStatus status)
{
    if (status == QProcess::CrashExit)
        appendLog(QStringLiteral("\n[umbra.exe crashed]\n"));
    else
        appendLog(QStringLiteral("\n[finished: exit %1]\n").arg(exitCode));
    setRunning(false);
}

void MainWindow::onError(QProcess::ProcessError error)
{
    if (error == QProcess::FailedToStart)
        appendLog(QStringLiteral("[error] failed to start umbra.exe\n"));
}

void MainWindow::appendLog(const QString &text)
{
    m_logView->moveCursor(QTextCursor::End);
    m_logView->insertPlainText(text);
    m_logView->moveCursor(QTextCursor::End);
}
