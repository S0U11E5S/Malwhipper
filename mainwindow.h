#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QFileInfo>
#include <QDir>
#include <clamav.h>

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void onFileDropped(const QString &filePath);

private:
    Ui::MainWindow *ui;
    struct cl_engine *m_engine = nullptr;

    bool initClamAV();
    void scanFile(const QString &filePath);
    void log(const QString &message);
};
#endif // MAINWINDOW_H
