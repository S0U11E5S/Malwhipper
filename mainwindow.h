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
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QCryptographicHash>
#include <QNetworkAccessManager>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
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
    void on_btnSelectFile_clicked();
    void on_btnScan_clicked();
    void on_btnStop_clicked();

    void theBrakes(bool stop);

    void filedrop(const QString &filePath);
    void progressUpdate(int current, int total);
    void threadLog(const QString &message, const QString &color);
    void progressLanding(int totalFiles, int viruses, const QStringList &oddFiles);
    void malwareBazaar(const QString &filePath);
    void onRequestFinished();

private:
    Ui::MainWindow *ui;
    QThread *clamThread = nullptr;
    OptimusScan *clamper = nullptr;
    bool ongoingScan = false;
    QNetworkAccessManager *networkManager = new QNetworkAccessManager(this);
    void clamStart(const QStringList &paths, bool isSystemScan);
    void setUiEnabled(bool enabled);
    bool ongoingOnlineScan = false;
};
#endif // MAINWINDOW_H
