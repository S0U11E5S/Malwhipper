#include "mainwindow.h"
#include "./ui_mainwindow.h"
#include "optimusscan.h"

QString hashEm(const QString &filePath) {
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) { return QString(); }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (hash.addData(&file)) { return QString(hash.result().toHex()); }
    return QString();
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    ui->progressBar->setValue(0);
    ui->progressBar->setVisible(false);
    ui->btnStop->setVisible(false);
    ui->offlineScan->setChecked(true);

    clamThread = new QThread(this);
    clamper = new OptimusScan();

    connect(clamper, &OptimusScan::progressChanged, this, &MainWindow::progressUpdate);
    connect(clamper, &OptimusScan::logMsg, this, &MainWindow::threadLog);
    connect(clamper, &OptimusScan::finished, this, &MainWindow::progressLanding);

    clamper->initialize();
    clamper->moveToThread(clamThread);
    connect(clamThread, &QThread::finished, clamper, &QObject::deleteLater);
    clamThread->start();

    connect(ui->dropArea, &DropArea::fileDropped, this, &MainWindow::filedrop);
}

MainWindow::~MainWindow()
{
    if (clamThread) { clamThread->quit(); clamThread->wait(); }
    QThreadPool::globalInstance()->waitForDone();
    delete ui;
}

void MainWindow::clamStart(const QStringList &paths, bool isSystemScan)
{
    if (ongoingScan) return;
    theBrakes(false);
    QMetaObject::invokeMethod(clamper, "startScan", Qt::QueuedConnection, Q_ARG(QStringList, paths), Q_ARG(bool, isSystemScan));
}

void MainWindow::filedrop(const QString &filePath)
{
    clamStart({filePath}, false);
}

void MainWindow::on_btnSelectFile_clicked()
{
    if (ongoingScan) return;
    theBrakes(true);

    QMessageBox msgBox(this);
    QPushButton *btnFile = msgBox.addButton("Файл / Архив", QMessageBox::AcceptRole);
    QPushButton *btnDir = msgBox.addButton("Папку", QMessageBox::AcceptRole);
    QString path;

    if (ui->offlineScan->isChecked()) {
        msgBox.setWindowTitle("Выбор");
        QString msg = "<center>Что просканировать?</center>";
        msgBox.setText(msg);
        msgBox.addButton("Отмена", QMessageBox::RejectRole);
        msgBox.exec();
    }

    if (msgBox.clickedButton() == btnFile or ui->onlineScan->isChecked()) { path = QFileDialog::getOpenFileName(this, "Выберите файл или архив"); }
    else if (msgBox.clickedButton() == btnDir) { path = QFileDialog::getExistingDirectory(this, "Выберите папку"); }

    if (!path.isEmpty()) {
        if (ui->onlineScan->isChecked()) { malwareBazaar(path); }
        else { clamStart({path}, false); }
    }
}

void MainWindow::on_btnScan_clicked()
{
    if (ongoingScan) return;
    theBrakes(true);

    if (QMessageBox::question(this, "Сканирование системы", "Проверить всю систему? Это может занять длительное время.",
        QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes) return;

    QStringList drives;
    for (const QFileInfo &drive : QDir::drives()) { if (drive.isReadable()) drives.append(drive.absoluteFilePath()); }
    clamStart(drives, true);

    theBrakes(false);
}

void MainWindow::progressUpdate(int current, int total)
{
    if (total == 0) { ui->progressBar->setRange(0, 0); }
    else {
        ui->progressBar->setRange(0, total);
        ui->progressBar->setValue(current);
        ui->progressBar->setFormat("%v из %m файлов (%p%)");
    }
}

void MainWindow::threadLog(const QString &message, const QString &color)
{
    QString timestamp = QDateTime::currentDateTime().toString("hh:mm:ss");
    QString text = QString("[%1] %2").arg(timestamp, message);
    QString safeText = text.toHtmlEscaped();

    if (!color.isEmpty()) {  safeText = QString("<span style=\"color:%1; font-weight:bold;\">%2</span>").arg(color, safeText); }
    ui->textLog->append(safeText);
}

void MainWindow::progressLanding(int totalFiles, int viruses, const QStringList &oddFiles)
{
    theBrakes(true);
    ui->progressBar->setRange(0, 100);
    ui->progressBar->setValue(100);

    if (viruses == 0) { threadLog(QString("Угроз не обнаружено! Проверено файлов: %1.").arg(totalFiles), "#2E7D32"); }
    else {
        threadLog(QString("ОБНАРУЖЕНО ВИРУСОВ: %1! Проверено файлов: %2.").arg(viruses).arg(totalFiles), "#C62828");
        threadLog("Список опасных файлов:", "#C62828");
        for (const QString &file : oddFiles) { threadLog(QString("  - %1").arg(file), "#C62828"); }
    }
}

void MainWindow::malwareBazaar(const QString &filePath) {
    QString hash = hashEm(filePath);
    if (hash.isEmpty()) { threadLog("Не удалось вычислить хеш файла.", "#C62828"); return; }
    ongoingOnlineScan = true;
    theBrakes(false);
    ui->progressBar->setRange(0, 0);
    ui->progressBar->setFormat("Проверка файла...");

    QNetworkRequest request(QUrl("https://mb-api.abuse.ch/api/v1/"));
    request.setRawHeader("Auth-Key", "4684d6ad0a0feb26e789530531648017658d47c0bd6fdae6");
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");
    QByteArray postData = "query=get_info&hash=" + hash.toUtf8();

    QNetworkReply *reply = networkManager->post(request, postData);
    connect(reply, &QNetworkReply::finished, this, [this, reply, filePath]() {
        if (reply->error() == QNetworkReply::NoError) {
            QByteArray data = reply->readAll();
            QJsonDocument doc = QJsonDocument::fromJson(data);
            QJsonObject obj = doc.object();

            QString qStatus = obj["query_status"].toString();
            if (qStatus == "ok" && obj["data"].toArray().size() > 0) { threadLog(QString("MalwareBazaar: Файл %1 известен как вредоносный!").arg(QFileInfo(filePath).fileName()), "#C62828"); }
            else if (qStatus == "hash_not_found") { threadLog(QString("MalwareBazaar: Файл %1 чист.").arg(QFileInfo(filePath).fileName()), "#2E7D32"); }
            else { threadLog("MalwareBazaar: Ответ - " + qStatus, ""); } }
        else { threadLog("Ошибка запроса к MalwareBazaar: " + reply->errorString(), "#FF8C00"); }
        reply->deleteLater();
        onRequestFinished();
    });
}

void MainWindow::onRequestFinished()
{
    ongoingOnlineScan = false;
    ui->progressBar->setRange(0, 100);
    ui->progressBar->setValue(100);
    ui->progressBar->setFormat("Готово");
    theBrakes(true);
}

void MainWindow::theBrakes(bool stop)
{
    ongoingScan = !stop;
    ui->progressBar->setVisible(!stop);
    ui->btnScan->setEnabled(stop);
    ui->btnSelectFile->setEnabled(stop);
    ui->dropArea->setEnabled(stop);
    ui->btnStop->setEnabled(!stop);
    ui->btnStop->setVisible(!stop);
}

void MainWindow::on_btnStop_clicked()
{
    QMetaObject::invokeMethod(clamper, "stopScan", Qt::QueuedConnection);
    threadLog("Запрос на остановку сканирования...", "#FF8C00");
    ui->btnStop->setEnabled(false);
}

