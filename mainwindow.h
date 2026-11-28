#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QFileInfo>
#include <QDir>
#include <QFileDialog>
#include <QDirIterator>
#include <QMessageBox>
#include <QStringList>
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
    void onSelectFileClicked();

private:
    Ui::MainWindow *ui;
    struct cl_engine *m_engine = nullptr;

    bool initClamAV();
    void scanPath(const QString &path);
    void scanFile(const QString &filePath, bool verbose = true);
    void log(const QString &message, const QString &color = "");

    int m_totalFiles = 0;
    int m_scannedFiles = 0;
    int m_virusesFound = 0;

    QStringList m_infectedFiles;
};
#endif // MAINWINDOW_H
