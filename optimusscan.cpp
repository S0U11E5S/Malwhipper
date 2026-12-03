#include "optimusscan.h"

OptimusScan::OptimusScan(QObject *parent)
    : QObject(parent) {}

OptimusScan::~OptimusScan() {
    stopScan();
    QThreadPool::globalInstance()->waitForDone();
    if (engine) { cl_engine_free(engine); }
}

void OptimusScan::initialize() {
    if (engine) return;
    if (!initClamAV()) { emit logMsg("Не удалось инициализировать ClamAV.", "#FF0000"); }
    else { return; }
}

bool OptimusScan::initClamAV()
{
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS) {
        emit logMsg("Ошибка cl_init", "#FF0000");
        return false;
    }
    engine = cl_engine_new();
    if (!engine) {
        emit logMsg("Ошибка создания движка cl_engine_new", "#FF0000");
        return false;
    }

    const char *dbDir = cl_retdbdir();
    unsigned int sigs = 0;
    cl_error_t ret = cl_load(dbDir, engine, &sigs, CL_DB_STDOPT);

    if (ret != CL_SUCCESS) { emit logMsg(QString("Не удалось загрузить базы данных. Ошибка: %1").arg(QString::fromUtf8(cl_strerror(ret))), "#FF8C00"); }
    if (cl_engine_compile(engine) != CL_SUCCESS) {
        emit logMsg("Ошибка компиляции движка cl_engine_compile", "#FF0000");
        cl_engine_free(engine);
        engine = nullptr;
        return false;
    }

    emit logMsg(QString("ClamAV: оффлайн сканирование готово к работе. Загружено сигнатур: %1").arg(sigs), "#7BD900");
    return true;
}

void OptimusScan::startScan(const QStringList &paths, bool isSystemScan)
{
    if (ongoingScan) return;
    ongoingScan = true;
    stopRequest = false;
    {
        QMutexLocker locker(&mutex);
        fileTotal = 0;
        scannedF = 0;
        virFound = 0;
        pending = 0;
        oddFiles.clear();
    }

    emit logMsg("Подсчет файлов...", "#FF8C00");
    emit progressChanged(0, 0);
    static const QStringList excluded = {
#ifdef Q_OS_WIN
        "C:/Windows/WinSxS", "C:/Windows/System32", "C:/Windows/SysWOW64", "C:/ProgramData/Microsoft", "/.git/", "/node_modules/", "/AppData/Local/Temp/",
#endif
        "/proc", "/sys", "/dev", "/run", "/snap", "/.git/", "/node_modules/", "/AppData/Local/Temp/", "/tmp/"
    };


    auto isExcluded = [&](const QString &p) {
        for (const QString &ex : excluded) { if (p.contains(ex, Qt::CaseInsensitive)) return true; }
        return false;
    };

    for (const QString &path : paths) {
        if (stopRequest) break;
        QFileInfo fi(path);
        if (fi.isFile()) {
            if (!isExcluded(path)) fileTotal++;
        } else if (fi.isDir()) {
            QDirIterator it(path, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            while (it.hasNext()) {
                if (stopRequest) break;
                if (fileTotal % 5000 == 0) QCoreApplication::processEvents();
                if (!isExcluded(it.next())) fileTotal++;
            }
        }
    }

    if (stopRequest) {
        ongoingScan = false;
        emit finished(scannedF, virFound, oddFiles);
        return;
    }
    if (fileTotal == 0) {
        emit logMsg("Не найдено файлов для сканирования.", "#FF8C00");
        ongoingScan = false;
        emit finished(0, 0, QStringList());
        return;
    }

    emit logMsg(QString("Найдено файлов: %1. Сканирование...").arg(fileTotal), "#00EAFF");
    emit progressChanged(0, fileTotal);

    for (const QString &path : paths) {
        if (stopRequest) break;
        QFileInfo fi(path);
        if (fi.isFile()) { if (!isExcluded(path)) submitFile(path); }
        else if (fi.isDir()) {
            QDirIterator it(path, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
            int submitted = 0;
            while (it.hasNext()) {
                if (stopRequest) break;
                QString currentFile = it.next();
                if (!isExcluded(currentFile)) { submitFile(currentFile); }
                if (++submitted % 5000 == 0) QCoreApplication::processEvents();
            }
        }
    }
}

void OptimusScan::stopScan()
{
    stopRequest = true;
}

void OptimusScan::submitFile(const QString &filePath)
{
    {
        QMutexLocker locker(&mutex);
        pending++;
    }
    QThreadPool::globalInstance()->start(new ScanTask(filePath, engine, this));
}

void OptimusScan::sequenceRes(const QString &filePath, int ret, const QString &virname)
{
    {
        QMutexLocker locker(&mutex);
        pending--;
        if (ret == -999) { locker.unlock(); isDone(); return; }
        scannedF++;

        if (ret == CL_VIRUS) {
            virFound++;
            emit infectedFound(filePath, virname);
            QString shortName = QFileInfo(filePath).fileName();
            QString reportEntry = QString("%1 (Угроза: %2)").arg(shortName, virname);
            oddFiles.append(reportEntry);
            emit logMsg(QString("ВИРУС: %1 [Файл: %2]").arg(virname, shortName), "#FF0000");
        }
    }

    emit progressChanged(scannedF, fileTotal);
    isDone();
}

void OptimusScan::isDone()
{
    QMutexLocker locker(&mutex);
    if (pending == 0 && ongoingScan) {
        ongoingScan = false;
        locker.unlock();
        emit finished(scannedF, virFound, oddFiles);
    }
}
