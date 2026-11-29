#include "optimusscan.h"

OptimusScan::OptimusScan(QObject *parent)
    : QObject(parent) {}

OptimusScan::~OptimusScan() {
    stopScan();
    QThreadPool::globalInstance()->waitForDone();
    if (m_engine) { cl_engine_free(m_engine); }
}

void OptimusScan::initialize() {
    if (m_engine) return;
    if (!initClamAV()) { emit logMsg("Не удалось инициализировать ClamAV.", "#C62828"); }
    else { return; }
}

bool OptimusScan::initClamAV()
{
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS) {
        emit logMsg("Ошибка cl_init", "#C62828");
        return false;
    }
    m_engine = cl_engine_new();
    if (!m_engine) {
        emit logMsg("Ошибка создания движка cl_engine_new", "#C62828");
        return false;
    }

    const char *dbDir = cl_retdbdir();
    unsigned int sigs = 0;
    int ret = cl_load(dbDir, m_engine, &sigs, CL_DB_STDOPT);

    if (ret != CL_SUCCESS) { emit logMsg(QString("Не удалось загрузить базы данных. Ошибка: %1").arg(QString::fromUtf8(cl_strerror(ret))), "#FF8C00"); }
    if (cl_engine_compile(m_engine) != CL_SUCCESS) {
        emit logMsg("Ошибка компиляции движка cl_engine_compile", "#C62828");
        cl_engine_free(m_engine);
        m_engine = nullptr;
        return false;
    }

    emit logMsg(QString("ClamAV: оффлайн сканирование готово к работе. Загружено сигнатур: %1").arg(sigs), "#2E7D32");
    return true;
}

void OptimusScan::startScan(const QStringList &paths, bool isSystemScan)
{
    if (m_isScanning) return;
    m_isScanning = true;
    m_stopRequested = false;
    {
        QMutexLocker locker(&m_mutex);
        m_totalFiles = 0;
        m_scannedFiles = 0;
        m_virusesFound = 0;
        m_pendingTasks = 0;
        m_infectedFiles.clear();
    }

    emit logMsg("Подсчет файлов...", "#FF8C00");
    emit progressChanged(0, 0);

    static const QStringList excluded = {
        "C:/Windows/WinSxS", "C:/Windows/System32", "C:/Windows/SysWOW64",
        "C:/ProgramData/Microsoft", "/.git/", "/node_modules/", "/AppData/Local/Temp/"
    };

    auto isExcluded = [&](const QString &p) {
        for (const QString &ex : excluded) { if (p.contains(ex, Qt::CaseInsensitive)) return true; }
        return false;
    };

    for (const QString &path : paths) {
        if (m_stopRequested) break;
        QFileInfo fi(path);
        if (fi.isFile()) {
            if (!isExcluded(path)) m_totalFiles++;
        } else if (fi.isDir()) {
            QDirIterator it(path, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            while (it.hasNext()) {
                if (m_stopRequested) break;
                if (m_totalFiles % 5000 == 0) QCoreApplication::processEvents();
                if (!isExcluded(it.next())) m_totalFiles++;
            }
        }
    }

    if (m_stopRequested) {
        m_isScanning = false;
        emit finished(m_scannedFiles, m_virusesFound, m_infectedFiles);
        return;
    }
    if (m_totalFiles == 0) {
        emit logMsg("Не найдено файлов для сканирования.", "#FF8C00");
        m_isScanning = false;
        emit finished(0, 0, QStringList());
        return;
    }

    emit logMsg(QString("Найдено файлов: %1. Сканирование...").arg(m_totalFiles), "#2a82da");
    emit progressChanged(0, m_totalFiles);

    for (const QString &path : paths) {
        if (m_stopRequested) break;
        QFileInfo fi(path);
        if (fi.isFile()) {
            if (!isExcluded(path)) submitFile(path);
        } else if (fi.isDir()) {
            QDirIterator it(path, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            int submitted = 0;
            while (it.hasNext()) {
                if (m_stopRequested) break;
                QString currentFile = it.next();
                if (!isExcluded(currentFile)) {
                    submitFile(currentFile);
                }
                if (++submitted % 5000 == 0) QCoreApplication::processEvents();
            }
        }
    }
}

void OptimusScan::stopScan()
{
    m_stopRequested = true;
}

void OptimusScan::submitFile(const QString &filePath)
{
    {
        QMutexLocker locker(&m_mutex);
        m_pendingTasks++;
    }
    QThreadPool::globalInstance()->start(new ScanTask(filePath, m_engine, this));
}

void OptimusScan::onTaskResult(const QString &filePath, int ret, const QString &virname)
{
    {
        QMutexLocker locker(&m_mutex);
        m_pendingTasks--;
        if (ret == -999) { locker.unlock(); checkCompletion(); return; }
        m_scannedFiles++;

        if (ret == CL_VIRUS) {
            m_virusesFound++;
            QString shortName = QFileInfo(filePath).fileName();
            QString reportEntry = QString("%1 (Угроза: %2)").arg(shortName, virname);
            m_infectedFiles.append(reportEntry);
            emit logMsg(QString("ВИРУС: %1 [Файл: %2]").arg(virname, shortName), "#C62828");
        }
    }

    emit progressChanged(m_scannedFiles, m_totalFiles);
    checkCompletion();
}

void OptimusScan::checkCompletion()
{
    QMutexLocker locker(&m_mutex);
    if (m_pendingTasks == 0 && m_isScanning) {
        m_isScanning = false;
        locker.unlock();
        emit finished(m_scannedFiles, m_virusesFound, m_infectedFiles);
    }
}