#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QFileInfo>
#include <QDir>
#include <QFileDialog>
#include <QDirIterator>
#include <QMessageBox>
#include <QStringList>
#include <QThread>
#include <clamav.h>

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class OptimusScan;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void filedrop(const QString &filePath);
    void on_btnSelectFile_clicked();
    void on_btnScan_clicked();
    void on_btnStop_clicked();

    void theBrakes(bool stop);

    void onWorkerProgress(int current, int total);
    void onWorkerLog(const QString &message, const QString &color);
    void onWorkerFinished(int totalFiles, int virusesFound, const QStringList &infectedFiles);

private:
    Ui::MainWindow *ui;
    QThread *m_scannerThread = nullptr;
    OptimusScan *m_scanManager = nullptr;
    bool m_isScanning = false;

    void startWorker(const QStringList &paths, bool isSystemScan);
    void setUiEnabled(bool enabled);
};
#endif // MAINWINDOW_H
