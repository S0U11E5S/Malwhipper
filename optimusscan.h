#ifndef OPTIMUSSCAN_H
#define OPTIMUSSCAN_H

#include <QObject>
#include <QStringList>
#include <QFileInfo>
#include <QDirIterator>
#include <QDir>
#include <QThread>
#include <QThreadPool>
#include <QDateTime>
#include <cstring>
#include <QMutex>
#include <QCoreApplication>
#include <atomic>
#include <clamav.h>

class OptimusScan : public QObject
{
    Q_OBJECT
public:
    explicit OptimusScan(QObject *parent = nullptr);
    ~OptimusScan();

    void initialize();
    bool isStopRequested() const { return stopRequest.load(); }

public slots:
    void startScan(const QStringList &paths, bool isSystemScan);
    void stopScan();
    void sequenceRes(const QString &filePath, int ret, const QString &virname);

signals:
    void progressChanged(int current, int total);
    void logMsg(const QString &message, const QString &color);
    void finished(int totalFiles, int virusesFound, const QStringList &infectedFiles);
    void infectedFound(const QString &filePath, const QString &virname);

private:
    struct cl_engine *engine = nullptr;
    bool initClamAV();

    void submitFile(const QString &filePath);
    void isDone();

    QMutex mutex;
    std::atomic<bool> stopRequest{false};

    int fileTotal = 0;
    int scannedF = 0;
    int virFound = 0;
    int pending = 0;
    QStringList oddFiles;
    bool ongoingScan = false;
};

class ScanTask : public QRunnable
{
public:
    ScanTask(const QString &filePath, struct cl_engine *engine, OptimusScan *manager)
        : pathF(filePath), engine(engine), manager(manager)
    { setAutoDelete(true); }

    void run() override {
        if (manager->isStopRequested()) {
            QMetaObject::invokeMethod(manager, "sequenceRes", Qt::QueuedConnection, Q_ARG(QString, ""), Q_ARG(int, -999), Q_ARG(QString, ""));
            return;
        }

        struct cl_scan_options options;
        memset(&options, 0, sizeof(struct cl_scan_options));
        options.parse |= ~0;
        options.general |= CL_SCAN_GENERAL_HEURISTICS;

        const char *virname = nullptr;
        unsigned long int scanned = 0;
        QString nativePath = QDir::toNativeSeparators(pathF);
        QByteArray encodedPath = QFile::encodeName(nativePath);

        cl_error_t ret = cl_scanfile(encodedPath.constData(), &virname, &scanned, engine, &options);
        QString vir = virname ? QString::fromUtf8(virname) : QString();
        QMetaObject::invokeMethod(manager, "sequenceRes", Qt::QueuedConnection, Q_ARG(QString, pathF), Q_ARG(int, ret), Q_ARG(QString, vir));
    }
private:
    QString pathF;
    struct cl_engine *engine;
    OptimusScan *manager;
};

#endif // OPTIMUSSCAN_H
