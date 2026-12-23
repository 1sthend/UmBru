#pragma once

#include <QHash>
#include <QMainWindow>
#include <QProcess>
#include <QString>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;

// Locate umbra.exe next to the GUI, in ..\build or under UMBRA_HOME.
QString umbraExecutablePath();

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void browseInput();
    void browseOutput();
    void browseStub();
    void runProtection();
    void cancelProtection();
    void onReadyReadStdout();
    void onReadyReadStderr();
    void onFinished(int exitCode, QProcess::ExitStatus status);
    void onError(QProcess::ProcessError error);

private:
    QWidget *buildOptionsGroup();
    QCheckBox *addFlag(class QGridLayout *grid, int row, int column,
                       const QString &name, const QString &label,
                       const QString &tip);
    QStringList buildArguments() const;
    void appendLog(const QString &text);
    void setRunning(bool running);

    QLineEdit *m_inputEdit;
    QLineEdit *m_outputEdit;
    QLineEdit *m_seedEdit;
    QLineEdit *m_stubEdit;
    QLineEdit *m_stubEntryEdit;
    QLineEdit *m_stubTlsEntryEdit;
    QLineEdit *m_stubConfigEdit;
    QLineEdit *m_extraArgsEdit;
    QSpinBox *m_decoysSpin;
    QSpinBox *m_fakeSectionsSpin;
    QComboBox *m_cfgPolicyCombo;
    QHash<QString, QCheckBox *> m_flagBoxes;
    QPushButton *m_runButton;
    QPushButton *m_cancelButton;
    QPlainTextEdit *m_logView;
    QProcess m_process;
};
