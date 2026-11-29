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
    bool isStopRequested() const { return m_stopRequested.load(); }

public slots:
    void startScan(const QStringList &paths, bool isSystemScan);
    void stopScan();
    void onTaskResult(const QString &filePath, int ret, const QString &virname);

signals:
    void progressChanged(int current, int total);
    void logMsg(const QString &message, const QString &color);
    void finished(int totalFiles, int virusesFound, const QStringList &infectedFiles);

private:
    struct cl_engine *m_engine = nullptr;
    bool initClamAV();

    void submitFile(const QString &filePath);
    void checkCompletion();

    QMutex m_mutex;
    std::atomic<bool> m_stopRequested{false};

    int m_totalFiles = 0;
    int m_scannedFiles = 0;
    int m_virusesFound = 0;
    int m_pendingTasks = 0;
    QStringList m_infectedFiles;
    bool m_isScanning = false;
};

class ScanTask : public QRunnable
{
public:
    ScanTask(const QString &filePath, struct cl_engine *engine, OptimusScan *manager)
        : m_filePath(filePath), m_engine(engine), m_manager(manager)
        { setAutoDelete(true); }

    void run() override {
        if (m_manager->isStopRequested()) {
            QMetaObject::invokeMethod(m_manager, "onTaskResult", Qt::QueuedConnection, Q_ARG(QString, ""), Q_ARG(int, -999), Q_ARG(QString, ""));
            return;
        }

        struct cl_scan_options options;
        memset(&options, 0, sizeof(struct cl_scan_options));
        options.parse |= ~0;
        options.general |= CL_SCAN_GENERAL_HEURISTICS;

        const char *virname = nullptr;
        unsigned long int scanned = 0;
        QString nativePath = QDir::toNativeSeparators(m_filePath);
        QByteArray encodedPath = QFile::encodeName(nativePath);

        int ret = cl_scanfile(encodedPath.constData(), &virname, &scanned, m_engine, &options);
        QString vir = virname ? QString::fromUtf8(virname) : QString();
        QMetaObject::invokeMethod(m_manager, "onTaskResult", Qt::QueuedConnection, Q_ARG(QString, m_filePath), Q_ARG(int, ret), Q_ARG(QString, vir));
    }
private:
    QString m_filePath;
    struct cl_engine *m_engine;
    OptimusScan *m_manager;
};

#endif // OPTIMUSSCAN_H
