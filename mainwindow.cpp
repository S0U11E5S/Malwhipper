#include "mainwindow.h"
#include "./ui_mainwindow.h"
#include "optimusscan.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    ui->progressBar->setValue(0);
    ui->progressBar->setVisible(false);
    ui->btnStop->setVisible(false);

    m_scannerThread = new QThread(this);
    m_scanManager = new OptimusScan();

    connect(m_scanManager, &OptimusScan::progressChanged, this, &MainWindow::onWorkerProgress);
    connect(m_scanManager, &OptimusScan::logMsg, this, &MainWindow::onWorkerLog);
    connect(m_scanManager, &OptimusScan::finished, this, &MainWindow::onWorkerFinished);

    m_scanManager->initialize();
    m_scanManager->moveToThread(m_scannerThread);
    connect(m_scannerThread, &QThread::finished, m_scanManager, &QObject::deleteLater);
    m_scannerThread->start();

    connect(ui->dropArea, &DropArea::fileDropped, this, &MainWindow::filedrop);
}

MainWindow::~MainWindow()
{
    if (m_scannerThread) {
        m_scannerThread->quit();
        m_scannerThread->wait();
    }
    QThreadPool::globalInstance()->waitForDone();
    delete ui;
}

void MainWindow::startWorker(const QStringList &paths, bool isSystemScan)
{
    if (m_isScanning) return;
    theBrakes(false);
    QMetaObject::invokeMethod(m_scanManager, "startScan", Qt::QueuedConnection, Q_ARG(QStringList, paths), Q_ARG(bool, isSystemScan));
}

void MainWindow::filedrop(const QString &filePath)
{
    startWorker({filePath}, false);
}

void MainWindow::on_btnSelectFile_clicked()
{
    if (m_isScanning) return;
    theBrakes(true);

    QMessageBox msgBox(this);
    msgBox.setWindowTitle("Выбор");
    QString msg = "<center>Что просканировать?</center>";
    msgBox.setText(msg);
    QPushButton *btnFile = msgBox.addButton("Файл / Архив", QMessageBox::AcceptRole);
    QPushButton *btnDir = msgBox.addButton("Папку", QMessageBox::AcceptRole);
    msgBox.addButton("Отмена", QMessageBox::RejectRole);
    msgBox.exec();

    QString path;
    if (msgBox.clickedButton() == btnFile) { path = QFileDialog::getOpenFileName(this, "Выберите файл или архив"); }
    else if (msgBox.clickedButton() == btnDir) { path = QFileDialog::getExistingDirectory(this, "Выберите папку"); }
    if (!path.isEmpty()) { startWorker({path}, false); }

    theBrakes(false);
}


void MainWindow::on_btnScan_clicked()
{
    if (m_isScanning) return;
    theBrakes(true);

    if (QMessageBox::question(this, "Сканирование системы", "Проверить всю систему? Это может занять длительное время.",
        QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes) return;
    QStringList drives;
    for (const QFileInfo &drive : QDir::drives()) { if (drive.isReadable()) drives.append(drive.absoluteFilePath()); }
    startWorker(drives, true);

    theBrakes(false);
}

void MainWindow::onWorkerProgress(int current, int total)
{
    if (total == 0) {
        ui->progressBar->setRange(0, 0);
    } else {
        ui->progressBar->setRange(0, total);
        ui->progressBar->setValue(current);
        ui->progressBar->setFormat("%v из %m файлов (%p%)");
    }
}

void MainWindow::onWorkerLog(const QString &message, const QString &color)
{
    QString timestamp = QDateTime::currentDateTime().toString("hh:mm:ss");
    QString text = QString("[%1] %2").arg(timestamp, message);
    QString safeText = text.toHtmlEscaped();

    if (!color.isEmpty()) {  safeText = QString("<span style=\"color:%1; font-weight:bold;\">%2</span>").arg(color, safeText); }
    ui->textLog->append(safeText);
}

void MainWindow::onWorkerFinished(int totalFiles, int virusesFound, const QStringList &infectedFiles)
{
    theBrakes(true);
    ui->progressBar->setRange(0, 100);
    ui->progressBar->setValue(100);

    if (virusesFound == 0) { onWorkerLog(QString("Угроз не обнаружено! Проверено файлов: %1.").arg(totalFiles), "#2E7D32"); }
    else {
        onWorkerLog(QString("ОБНАРУЖЕНО ВИРУСОВ: %1! Проверено файлов: %2.").arg(virusesFound).arg(totalFiles), "#C62828");
        onWorkerLog("Список опасных файлов:", "#C62828");
        for (const QString &file : infectedFiles) { onWorkerLog(QString("  - %1").arg(file), "#C62828"); }
    }
}

void MainWindow::theBrakes(bool stop)
{
    m_isScanning = !stop;
    ui->progressBar->setVisible(!stop);
    ui->btnScan->setEnabled(stop);
    ui->btnSelectFile->setEnabled(stop);
    ui->dropArea->setEnabled(stop);
    ui->btnStop->setEnabled(!stop);
    ui->btnStop->setVisible(!stop);
}

void MainWindow::on_btnStop_clicked()
{
    QMetaObject::invokeMethod(m_scanManager, "stopScan", Qt::QueuedConnection);
    onWorkerLog("Запрос на остановку сканирования...", "#FF8C00");
    ui->btnStop->setEnabled(false);
}

