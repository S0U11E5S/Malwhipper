#include "mainwindow.h"
#include "./ui_mainwindow.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    ui->progressBar->setValue(0);
    ui->progressBar->setVisible(false);

    if (!initClamAV()) { log("Не удалось инициализировать ClamAV. Проверьте наличие баз."); }
    else { log("ClamAV готов к работе."); }

    connect(ui->dropArea, &DropArea::fileDropped, this, &MainWindow::onFileDropped);
    connect(ui->btnSelectFile, &QPushButton::clicked, this, &MainWindow::onSelectFileClicked);
}

MainWindow::~MainWindow()
{
    if (m_engine) { cl_engine_free(m_engine); }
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
    scanPath(filePath);
}

void MainWindow::onSelectFileClicked()
{
    QMessageBox msgBox(this);
    msgBox.setWindowTitle("Выбор");
    msgBox.setText("Что вы хотите просканировать?");
    msgBox.setIcon(QMessageBox::Question);

    QPushButton *btnFile = msgBox.addButton("Файл / Архив", QMessageBox::AcceptRole);
    QPushButton *btnDir = msgBox.addButton("Папку", QMessageBox::AcceptRole);
    msgBox.addButton("Отмена", QMessageBox::RejectRole);

    msgBox.exec();

    QString path;
    if (msgBox.clickedButton() == btnFile) { path = QFileDialog::getOpenFileName(this, "Выберите файл или архив"); }
    else if (msgBox.clickedButton() == btnDir) { path = QFileDialog::getExistingDirectory(this, "Выберите папку"); }
    if (!path.isEmpty()) { scanPath(path); }
}

void MainWindow::scanPath(const QString &path)
{
    QFileInfo fi(path);
    m_virusesFound = 0;
    m_infectedFiles.clear();
    ui->progressBar->setVisible(true);

    if (fi.isDir()) {
        log(QString("Сканирование папки: %1").arg(path));
        m_totalFiles = 0;
        QDirIterator countIt(path, QDir::Files, QDirIterator::Subdirectories);
        while (countIt.hasNext()) { countIt.next(); m_totalFiles++; }
        if (m_totalFiles == 0) { log("В папке нет файлов для сканирования.", "#FF8C00"); return; }

        ui->progressBar->setMaximum(m_totalFiles);
        ui->progressBar->setValue(0);
        m_scannedFiles = 0;

        QDirIterator it(path, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            scanFile(it.next(), false);
            m_scannedFiles++;
            ui->progressBar->setValue(m_scannedFiles);
            QApplication::processEvents();
        }

        if (m_virusesFound == 0) { log(QString("Папка чиста. Проверено файлов: %1.").arg(m_totalFiles), "#2E7D32"); }
        else {  log(QString("ОБНАРУЖЕНО ВИРУСОВ: %1! Проверено файлов: %2.").arg(m_virusesFound).arg(m_totalFiles), "#C62828");
                log("Список опасных файлов:", "#C62828");
                for (const QString &infectedFile : m_infectedFiles) { log(QString("  - %1").arg(infectedFile), "#C62828"); }
        }

    } else if (fi.isFile()) {
        ui->progressBar->setMaximum(1);
        ui->progressBar->setValue(0);
        scanFile(path, true);
        ui->progressBar->setValue(1);
        if (m_virusesFound > 0) { log("Файл заражен!", "#C62828"); }
        else { log("Файл чист.", "#2E7D32"); }
    } else { log(QString("Путь не найден: %1").arg(path), "#FF8C00"); }

    ui->progressBar->setVisible(false);
}

void MainWindow::scanFile(const QString &filePath, bool verbose)
{
    if (!m_engine) return;

    log(QString("Сканирование: %1").arg(QFileInfo(filePath).fileName()));

    struct cl_scan_options options;
    memset(&options, 0, sizeof(struct cl_scan_options));
    options.parse |= ~0;
    options.general |= CL_SCAN_GENERAL_HEURISTICS;

    const char *virname = nullptr;
    unsigned long int scanned = 0;

    QString nativePath = QDir::toNativeSeparators(filePath);
    QByteArray encodedPath = QFile::encodeName(nativePath);

    int ret = cl_scanfile(encodedPath.constData(), &virname, &scanned, m_engine, &options);
    QString shortName = QFileInfo(filePath).fileName();
    QString threatName = "";
    QString reportEntry = "";

    switch (ret) {
    case CL_CLEAN: break;
    case CL_VIRUS:
        m_virusesFound++;
        threatName = QString::fromUtf8(virname);
        m_infectedFiles.append(reportEntry);
        reportEntry = QString("%1 (Угроза: %2)").arg(shortName, threatName);
        log(QString("ВИРУС: %1 [Файл: %2]").arg(threatName, shortName), "#C62828"); break;
    default: log(QString("Ошибка сканирования (%1): %2").arg(shortName).arg(QString::fromUtf8(cl_strerror(ret))), "#FF8C00"); break;
    }
}

void MainWindow::log(const QString &message, const QString &color)
{
    QString timestamp = QDateTime::currentDateTime().toString("hh:mm:ss");
    QString text = QString("[%1] %2").arg(timestamp, message);
    QString safeText = text.toHtmlEscaped();
    if (!color.isEmpty()) { safeText = QString("<span style=\"color:%1; font-weight:bold;\">%2</span>").arg(color, safeText); }
    ui->textLog->append(safeText);
}