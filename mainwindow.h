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
#include <QPainter>
#include <QLinearGradient>
#include <QPixmap>
#include <QMouseEvent>
#include <QEvent>
#include <QWindow>
#include <QProcess>
#include <QStandardPaths>
#include <QMap>
#include <clamav.h>

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

class OptimusScan;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    bool eventFilter(QObject *obj, QEvent *event) override;
    void changeEvent(QEvent *event) override;

private slots:
    void on_btnSelectFile_clicked();
    void on_btnTriage_clicked();
    void on_btnScan_clicked();
    void on_btnStop_clicked();
    void on_btnMinimize_clicked();
    void on_btnMaximize_clicked();
    void on_btnClose_clicked();
    void on_offlineScan_toggled(bool checked);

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
    bool ongoingOnlineScan = false;

    QMap<QString, QString> infectedVerdicts;

    QPixmap bgPixmap;
    bool dragging = false;
    QPoint dragPos;
    Qt::Edges resizeEdges = Qt::Edges();
    QPoint resizeStartPos;
    QRect  resizeStartGeom;
    bool resizing = false;

    void loadBackground();
    void applyStyles();
    void updateCursorForPos(const QPoint &pos);

    bool isClamAVInstalled();
    bool hasClamAVDatabases();
    void ensureClamAV();
    void installClamAV();
    void updateClamAVDefinitions();
    QStringList installCommandForDistro();
    QString privilegedProgram() const;
};

#endif // MAINWINDOW_H
