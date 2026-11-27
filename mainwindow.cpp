#include "mainwindow.h"
#include "./ui_mainwindow.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    if (!initClamAV()) { log("Не удалось инициализировать ClamAV. Проверьте наличие баз."); }
    else { log("ClamAV готов к работе."); }

    connect(ui->dropArea, &DropArea::fileDropped, this, &MainWindow::onFileDropped);
}

MainWindow::~MainWindow()
{
    delete ui;
}

bool MainWindow::initClamAV()
{
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS) { return false; }
    m_engine = cl_engine_new();
    if (!m_engine) { return false; }

    const char *dbPath = "database";
    unsigned int sigs = 0;
    int ret = cl_load(dbPath, m_engine, &sigs, CL_DB_STDOPT);
    if (ret != CL_SUCCESS) {
        cl_engine_free(m_engine);
        m_engine = nullptr;
        return false;
    }

    ret = cl_engine_compile(m_engine);
    if (ret != CL_SUCCESS) {
        cl_engine_free(m_engine);
        m_engine = nullptr;
        return false;
    }

    log(QString("Загружено сигнатур: %1").arg(sigs));
    return true;
}

void MainWindow::onFileDropped(const QString &filePath)
{
    scanFile(filePath);
}

void MainWindow::scanFile(const QString &filePath)
{
    if (!m_engine) { log("Сканирование ClamAV недоступно."); return; }
    QFileInfo fi(filePath);
    if (!fi.exists() || !fi.isFile()) { log(QString("Файл не найден или не является файлом: %1").arg(filePath)); return; }
    log(QString("Сканирование: %1").arg(fi.fileName()));

    struct cl_scan_options options;
    memset(&options, 0, sizeof(struct cl_scan_options));
    options.parse |= ~0;
    options.general |= CL_SCAN_GENERAL_HEURISTICS;

    const char *virname = nullptr;
    unsigned long int scanned = 0;
    QString nativePath = QDir::toNativeSeparators(filePath);
    QByteArray encodedPath = QFile::encodeName(nativePath);
    qDebug() << "Scanning path:" << filePath;
    qDebug() << "Encoded path:" << QFile::encodeName(filePath);
    int ret = cl_scanfile(encodedPath.constData(), &virname, &scanned, m_engine, &options);

    switch (ret)
    {
        case CL_CLEAN: log("Файл чист."); break;
        case CL_VIRUS: log(QString("Обнаружен вирус: %1").arg(QString::fromUtf8(virname))); break;
        default: log(QString("Ошибка сканирования (код %1): %2").arg(ret).arg(QString::fromUtf8(cl_strerror(ret)))); break;
    }
}

void MainWindow::log(const QString &message)
{
    QString timestamp = QDateTime::currentDateTime().toString("hh:mm:ss");
    ui->textLog->append(QString("[%1] %2").arg(timestamp, message));
}