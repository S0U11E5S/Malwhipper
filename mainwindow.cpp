#include "mainwindow.h"
#include "./ui_mainwindow.h"
#include "optimusscan.h"
#include "triagedialog.h" // >>> TRIAGE: диалог «паспорта файла»
#include <QApplication>
#include <QCoreApplication>

static inline QPoint evPos(QMouseEvent *e) {
#if QT_VERSION >= QT_VERSION_CHECK(6,0,0)
    return e->position().toPoint();
#else
    return e->pos();
#endif
}
static inline QPoint evGlobalPos(QMouseEvent *e) {
#if QT_VERSION >= QT_VERSION_CHECK(6,0,0)
    return e->globalPosition().toPoint();
#else
    return e->globalPos();
#endif
}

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

    setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
    setMinimumSize(640, 580);
    setMouseTracking(true);
    ui->centralwidget->setMouseTracking(true);

    loadBackground();
    applyStyles();

    ui->progressBar->setValue(0);
    ui->progressBar->setVisible(false);
    ui->btnStop->setVisible(false);
    ui->offlineScan->setChecked(true);

    ui->titleBar->installEventFilter(this);
    ui->titleLabel->installEventFilter(this);

    on_offlineScan_toggled(ui->offlineScan->isChecked());
#ifdef Q_OS_LINUX
    ensureClamAV();
#endif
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
    connect(clamper, &OptimusScan::infectedFound, this, [this](const QString &filePath, const QString &virname) { infectedVerdicts.insert(filePath, virname); });
}

MainWindow::~MainWindow()
{
    if (clamThread) { clamThread->quit(); clamThread->wait(); }
    QThreadPool::globalInstance()->waitForDone();
    delete ui;
}

void MainWindow::loadBackground()
{
    const QString appDir = QCoreApplication::applicationDirPath();
#ifdef Q_OS_LINUX
    const QString bgIsAt = appDir + "/../malback.png";
#else
    const QString bgIsAt = appDir + "/../../malback.png";
#endif
    QPixmap pm(bgIsAt);
    bgPixmap = pm;
}

void MainWindow::paintEvent(QPaintEvent *event)
{
    QPainter painter(this);
    if (!bgPixmap.isNull()) {
        QPixmap scaled = bgPixmap.scaled(size(), Qt::KeepAspectRatioByExpanding, Qt::SmoothTransformation);
        int x = (scaled.width() - width()) / 2;
        int y = (scaled.height() - height()) / 2;
        painter.drawPixmap(-x, -y, scaled);
    } else {
        QLinearGradient grad(0, 0, 0, height());
        grad.setColorAt(0, QColor("#10192e"));
        grad.setColorAt(1, QColor("#20325c"));
        painter.fillRect(rect(), grad);
    }
    QMainWindow::paintEvent(event);
}

void MainWindow::applyStyles()
{
    QString qss = R"(
        QMainWindow, QWidget#centralwidget, QWidget#contentWidget { background: transparent; }

        QWidget#titleBar {
            background: rgba(16, 25, 46, 210);
            border-bottom: 1px solid #20325c;
        }
        QLabel#titleLabel {
            color: #e8eefc;
            font-family: 'Stencil', 'Arial Black', 'Arial';
            font-size: 18px;
            font-weight: bold;
            padding-left: 8px;
        }

        QPushButton#btnMinimize, QPushButton#btnMaximize, QPushButton#btnClose {
            background: transparent;
            color: #e8eefc;
            border: none;
            border-radius: 0px;
            font-family: 'Segoe UI', 'Arial';
            font-size: 15px;
            padding: 0px;
        }
        QPushButton#btnMinimize:hover, QPushButton#btnMaximize:hover { background: #20325c; }
        QPushButton#btnClose:hover { background: #c62828; }

        QRadioButton { color: #d0d9ef; font-size: 13px; spacing: 6px; }
        QRadioButton::indicator { width: 16px; height: 16px; border-radius: 9px; }
        QRadioButton::indicator:unchecked {
            border: 2px solid #4a5d8a;
            background: #20325c;
        }
        QRadioButton::indicator:checked {
            border: 2px solid #2a82da;
            background: #2a82da;
        }

        QPushButton {
            background: #20325c;
            color: #e8eefc;
            border: 1px solid #2f4a80;
            border-radius: 6px;
            padding: 8px 16px;
            font-size: 13px;
            font-weight: 600;
        }
        QPushButton:hover   { background: #2b4379; border-color: #4a6bb3; }
        QPushButton:pressed { background: #16223f; }
        QPushButton:disabled{ background: #1a2542; color: #6a7899; border-color: #2a3a5c; }

        QTextBrowser#textLog {
            background: rgba(16, 25, 46, 215);
            color: #d0d9ef;
            border: 1px solid #2f4a80;
            border-radius: 6px;
            padding: 6px;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 12px;
        }

        QProgressBar {
            background: rgba(16, 25, 46, 200);
            border: 1px solid #2f4a80;
            border-radius: 6px;
            text-align: center;
            color: #e8eefc;
            font-weight: bold;
            min-height: 26px;
        }
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                        stop:0 #2a82da, stop:1 #4a6bb3);
            border-radius: 5px;
        }
    )";
    setStyleSheet(qss);
}

bool MainWindow::eventFilter(QObject *obj, QEvent *event)
{
    if (obj == ui->titleBar || obj == ui->titleLabel) {
        if (event->type() == QEvent::MouseButtonDblClick) { on_btnMaximize_clicked(); return true; }
        if (event->type() == QEvent::MouseButtonPress) {
            auto *me = static_cast<QMouseEvent*>(event);
            if (me->button() == Qt::LeftButton) {
                if (windowHandle()) { windowHandle()->startSystemMove(); }
                else {
                    dragging = true;
                    dragPos = evGlobalPos(me) - frameGeometry().topLeft();
                }
                return true;
            }
        }
        if (event->type() == QEvent::MouseMove) {
            auto *me = static_cast<QMouseEvent*>(event);
            if (dragging && (me->buttons() & Qt::LeftButton) && !isMaximized()) {
                move(evGlobalPos(me) - dragPos);
                return true;
            }
        }
        if (event->type() == QEvent::MouseButtonRelease) { dragging = false; return true; }
    }
    return QMainWindow::eventFilter(obj, event);
}

void MainWindow::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && !isMaximized()) {
        const int m = 8;
        QPoint p = evPos(event);
        QRect r = rect();
        Qt::Edges e;
        if (p.x() <= m) e |= Qt::LeftEdge;
        if (p.x() >= r.width() - m) e |= Qt::RightEdge;
        if (p.y() <= m) e |= Qt::TopEdge;
        if (p.y() >= r.height() - m) e |= Qt::BottomEdge;

        if (e != Qt::Edges()) {
            if (windowHandle()) { windowHandle()->startSystemResize(e); }
            event->accept();
            return;
        }
    }
    QMainWindow::mousePressEvent(event);
}

void MainWindow::mouseMoveEvent(QMouseEvent *event)
{
    updateCursorForPos(evPos(event));
    QMainWindow::mouseMoveEvent(event);
}

void MainWindow::mouseReleaseEvent(QMouseEvent *event)
{
    updateCursorForPos(evPos(event));
    QMainWindow::mouseReleaseEvent(event);
}

void MainWindow::updateCursorForPos(const QPoint &pos)
{
    if (isMaximized()) { unsetCursor(); return; }

    const int m = 8;
    QRect r = rect();
    bool left = pos.x() <= m;
    bool right = pos.x() >= r.width() - m;
    bool top = pos.y() <= m;
    bool bottom = pos.y() >= r.height() - m;

    if ((left && top) || (right && bottom)) setCursor(Qt::SizeFDiagCursor);
    else if ((right && top) || (left && bottom)) setCursor(Qt::SizeBDiagCursor);
    else if (left || right) setCursor(Qt::SizeHorCursor);
    else if (top || bottom) setCursor(Qt::SizeVerCursor);
    else unsetCursor();
}

void MainWindow::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::WindowStateChange) {
        ui->btnMaximize->setText(isMaximized() ? QString::fromUtf8("❐") : QString::fromUtf8("□"));
        const int m = isMaximized() ? 0 : 6;
        ui->mainLayout->setContentsMargins(m, m, m, m);
    }
    QMainWindow::changeEvent(event);
}

void MainWindow::on_btnMinimize_clicked() { showMinimized(); }
void MainWindow::on_btnMaximize_clicked() { isMaximized() ? showNormal() : showMaximized(); }
void MainWindow::on_btnClose_clicked()    { close(); }

void MainWindow::on_offlineScan_toggled(bool checked)
{
    if (!ongoingScan) ui->btnScan->setEnabled(checked);
}

bool MainWindow::isClamAVInstalled()
{
    QProcess check;
    check.start("clamscan", QStringList() << "--version");
    check.waitForFinished(3000);
    return check.exitCode() == 0;
}

bool MainWindow::hasClamAVDatabases()
{
    static const QStringList dirs = { "/var/lib/clamav", "/usr/local/share/clamav" };
    for (const QString &d : dirs) {
        QDir dir(d);
        if (!dir.exists()) continue;
        const QStringList filters = { "*.cvd", "*.cld" };
        if (!dir.entryList(filters, QDir::Files).isEmpty()) return true;
    }
    return false;
}

QStringList MainWindow::installCommandForDistro()
{
    auto exists = [](const QString &bin) { return !QStandardPaths::findExecutable(bin).isEmpty(); };
    if (exists("apt-get"))
        return { "apt-get", "install", "-y", "clamav", "clamav-freshclam" };
    if (exists("dnf"))
        return { "dnf", "install", "-y", "clamav", "clamav-update" };
    if (exists("pacman"))
        return { "pacman", "-S", "--noconfirm", "clamav" };
    if (exists("zypper"))
        return { "zypper", "--non-interactive", "install", "clamav" };
    return {};
}

void MainWindow::ensureClamAV()
{
    const bool binOk   = isClamAVInstalled();
    const bool basesOk = binOk && hasClamAVDatabases();
    if (binOk && basesOk) return;

    QString reason;
    if (!binOk) reason = "Утилита clamscan не найдена в системе.";
    else reason = "Не найдены вирусные базы ClamAV.";

    auto answer = QMessageBox::question(
        this,
        "ClamAV не готов к работе",
        reason + "\n\n"
                 "Для оффлайн-сканирования нужен установленный ClamAV с базами.\n\n"
                 "Установить/обновить ClamAV сейчас?\n"
                 "(потребуется пароль администратора)",
        QMessageBox::Yes | QMessageBox::No);

    if (answer != QMessageBox::Yes) return;
    if (!binOk) { installClamAV(); }
    else { updateClamAVDefinitions(); }
}

void MainWindow::installClamAV()
{
    QStringList pkgCmd = installCommandForDistro();
    if (pkgCmd.isEmpty()) {
        QMessageBox::warning(this, "Ошибка", "Не удалось определить пакетный менеджер вашего дистрибутива.\n" "Установите ClamAV вручную (пакет: clamav).");
        return;
    }
    QString program = "pkexec";
    QStringList args;
    args << pkgCmd;

    auto *proc = new QProcess(this);
    proc->setProcessChannelMode(QProcess::MergedChannels);

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err == QProcess::FailedToStart) {
            proc->deleteLater();
            QMessageBox::warning(this, "pkexec не найден", "Утилита pkexec недоступна. Установите ClamAV вручную, например:\n" "sudo apt install clamav clamav-freshclam");
        }
    });

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, [this, proc](int code, QProcess::ExitStatus status) {
        QByteArray out = proc->readAll();
        proc->deleteLater();
        if (status != QProcess::NormalExit || code != 0) {
            threadLog(QString("Установка ClamAV не удалась (код %1). " "Проверьте подключение к интернету и права доступа.").arg(code), "#FF8C00");
            return;
        }

        threadLog("ClamAV успешно установлен. Загружаю вирусные базы...", "#2E7D32");
        updateClamAVDefinitions();
    });
    threadLog("Запуск установки ClamAV через pkexec...", "#2A82DA");
    proc->start(program, args);
}

void MainWindow::updateClamAVDefinitions()
{
    auto *proc = new QProcess(this);
    proc->setProcessChannelMode(QProcess::MergedChannels);

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err == QProcess::FailedToStart) {
            proc->deleteLater();
            threadLog("Не удалось запустить freshclam. " "Запустите его вручную: sudo freshclam", "#FF8C00");
        }
    });

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, [this, proc](int code, QProcess::ExitStatus status) {
        QByteArray out = proc->readAll();
        proc->deleteLater();
        if (status != QProcess::NormalExit) { threadLog("freshclam завершился с ошибкой.", "#FF8C00"); return; }
        if (code != 0) { threadLog("freshclam: базы, возможно, уже актуальны " "или нет доступа к зеркалам.", "#FF8C00"); }
        else { threadLog("Базы ClamAV успешно обновлены. " "Перезапустите приложение для полного сканирования.", "#2E7D32"); }
    });

    threadLog("Обновление вирусных баз ClamAV (freshclam)...", "#2a82da");
    proc->start("pkexec", QStringList() << "freshclam");
}

void MainWindow::clamStart(const QStringList &paths, bool isSystemScan)
{
    if (ongoingScan) return;
    infectedVerdicts.clear();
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
    QPushButton *btnDir  = msgBox.addButton("Папку", QMessageBox::AcceptRole);
    QString path;

    if (ui->offlineScan->isChecked()) {
        msgBox.setWindowTitle("Выбор");
        msgBox.setText("<center>Что просканировать?</center>");
        msgBox.addButton("Отмена", QMessageBox::RejectRole);
        msgBox.exec();
    }

    if (msgBox.clickedButton() == btnFile || ui->onlineScan->isChecked()) { path = QFileDialog::getOpenFileName(this, "Выберите файл или архив"); }
    else if (msgBox.clickedButton() == btnDir) { path = QFileDialog::getExistingDirectory(this, "Выберите папку"); }

    if (!path.isEmpty()) {
        if (ui->onlineScan->isChecked()) { malwareBazaar(path); }
        else { clamStart({path}, false); }
    }
}

void MainWindow::on_btnTriage_clicked()
{
    if (ongoingScan) return;

    const QString path = QFileDialog::getOpenFileName(this, "Выберите файл для анализа");
    if (path.isEmpty()) return;

    threadLog("Статический анализ: " + path, "#2A82DA");
    auto *dlg = new TriageDialog(QStringList{ path }, QMap<QString, QString>(), this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->show();
}

void MainWindow::on_btnScan_clicked()
{
    if (ongoingScan) return;
    if (!ui->offlineScan->isChecked()) { threadLog("Сканирование системы доступно только в оффлайн-режиме.", "#FF8C00"); return; }

    theBrakes(true);

    if (QMessageBox::question(this, "Сканирование системы", "Проверить всю систему? Это может занять длительное время.", QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes) return;
    QStringList drives;
    for (const QFileInfo &drive : QDir::drives()) { if (drive.isReadable()) drives.append(drive.absoluteFilePath()); }
    clamStart(drives, true);

    theBrakes(false);
}

void MainWindow::progressUpdate(int current, int total)
{
    if (total == 0) {
        ui->progressBar->setRange(0, 0);
    } else {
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

    if (!color.isEmpty()) { safeText = QString("<span style=\"color:%1; font-weight:bold;\">%2</span>").arg(color, safeText); }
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

        if (!infectedVerdicts.isEmpty()) {
            const int kMaxPassports = 30;
            QStringList paths = infectedVerdicts.keys();
            const bool capped = paths.size() > kMaxPassports;
            if (capped) { paths = paths.mid(0, kMaxPassports); }

            const QString question = QString("Построить паспорта риска для %1 обнаруженного(ых) файла(ов)?%2").arg(paths.size()).arg(capped ? QStringLiteral("\n(будут проанализированы первые 30)") : QString());
            if (QMessageBox::question(this, "Паспорта риска", question, QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes) {
                auto *dlg = new TriageDialog(paths, infectedVerdicts, this);
                dlg->setAttribute(Qt::WA_DeleteOnClose);
                dlg->show();
            }
        }
    }
}

void MainWindow::malwareBazaar(const QString &filePath)
{
    QString hash = hashEm(filePath);
    if (hash.isEmpty()) {
        threadLog("Не удалось вычислить хеш файла.", "#C62828");
        return;
    }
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
            else { threadLog("MalwareBazaar: Ответ - " + qStatus, ""); }
        } else { threadLog("Ошибка запроса к MalwareBazaar: " + reply->errorString(), "#FF8C00"); }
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
    ui->btnSelectFile->setEnabled(stop);
    ui->btnTriage->setEnabled(stop); // >>> TRIAGE
    ui->dropArea->setEnabled(stop);
    ui->btnStop->setEnabled(!stop);
    ui->btnStop->setVisible(!stop);
    ui->btnScan->setEnabled(stop && ui->offlineScan->isChecked());
}

void MainWindow::on_btnStop_clicked()
{
    QMetaObject::invokeMethod(clamper, "stopScan", Qt::QueuedConnection);
    threadLog("Запрос на остановку сканирования...", "#FF8C00");
    ui->btnStop->setEnabled(false);
}
