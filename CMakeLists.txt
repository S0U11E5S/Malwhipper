cmake_minimum_required(VERSION 3.16)

project(Malwhipper VERSION 0.1 LANGUAGES CXX)

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets Network)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets Network)

set(PROJECT_SOURCES
        main.cpp
        mainwindow.cpp
        mainwindow.h
        mainwindow.ui
        droparea.h droparea.cpp
        optimusscan.h optimusscan.cpp
        triage.h triage.cpp
        triagedialog.h triagedialog.cpp
)

if(WIN32)
    set(PROJECT_SOURCES ${PROJECT_SOURCES} icon.rc)
endif()

if(${QT_VERSION_MAJOR} GREATER_EQUAL 6)
    qt_add_executable(Malwhipper
        MANUAL_FINALIZATION
        ${PROJECT_SOURCES}
    )
# Define target properties for Android with Qt 6 as:
#    set_property(TARGET Malwhipper APPEND PROPERTY QT_ANDROID_PACKAGE_SOURCE_DIR
#                 ${CMAKE_CURRENT_SOURCE_DIR}/android)
# For more information, see: https://doc.qt.io/qt-6/qt-add-executable.html#target-creation
else()
    if(ANDROID)
        add_library(Malwhipper SHARED
            ${PROJECT_SOURCES}
        )
# Define properties for Android with Qt 5 after find_package() calls as:
#    set(ANDROID_PACKAGE_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/android")
    else()
        add_executable(Malwhipper
            ${PROJECT_SOURCES}
        )
    endif()
endif()

target_link_libraries(Malwhipper PRIVATE Qt${QT_VERSION_MAJOR}::Widgets Qt${QT_VERSION_MAJOR}::Network)
target_include_directories(Malwhipper PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(Malwhipper PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/clamAV_dlls)

if(WIN32)
    target_include_directories(Malwhipper PRIVATE "C:/vcpkg/vcpkg/installed/x64-windows/include")
    target_link_directories(Malwhipper PRIVATE "C:/vcpkg/vcpkg/installed/x64-windows/lib")
    target_link_libraries(Malwhipper PRIVATE clamav)
endif()
# >>> TRIAGE: исправлено — Q_OS_LINUX/Q_OS_MAC это C++-макросы, в CMake они
# всегда ложны, из-за чего линковка ClamAV под Linux/macOS не включалась.
# Используются нормальные платформенные проверки CMake.
if(APPLE)
    find_path(CLAMAV_INCLUDE_DIR NAMES clamav.h PATHS /opt/homebrew/include /usr/local/include PATH_SUFFIXES clamav)
    find_library(CLAMAV_LIBRARY NAMES clamav PATHS /opt/homebrew/lib /usr/local/lib)
    find_package(OpenSSL REQUIRED)
    target_include_directories(Malwhipper PRIVATE ${OPENSSL_INCLUDE_DIR})
    execute_process( COMMAND brew --prefix openssl@3 OUTPUT_VARIABLE OPENSSL_HOMEBREW_PREFIX OUTPUT_STRIP_TRAILING_WHITESPACE )
    target_include_directories(Malwhipper PRIVATE "${OPENSSL_HOMEBREW_PREFIX}/include")
    target_include_directories(Malwhipper PRIVATE ${CLAMAV_INCLUDE_DIR})
    target_link_libraries(Malwhipper PRIVATE ${CLAMAV_LIBRARY} OpenSSL::SSL OpenSSL::Crypto)
endif()
if(UNIX AND NOT APPLE)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(CLAMAV REQUIRED libclamav)
    target_include_directories(Malwhipper PRIVATE ${CLAMAV_INCLUDE_DIRS})
    target_link_directories(Malwhipper PRIVATE ${CLAMAV_LIBRARY_DIRS})
    target_link_libraries(Malwhipper PRIVATE ${CLAMAV_LIBRARIES})
endif()

if(${QT_VERSION} VERSION_LESS 6.1.0)
  set(BUNDLE_ID_OPTION MACOSX_BUNDLE_GUI_IDENTIFIER com.example.Malwhipper)
endif()
set_target_properties(Malwhipper PROPERTIES
    ${BUNDLE_ID_OPTION}
    MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
    MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
    MACOSX_BUNDLE TRUE
    WIN32_EXECUTABLE TRUE
)

include(GNUInstallDirs)
install(TARGETS Malwhipper
    BUNDLE DESTINATION .
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# >>> TRIAGE: консольная утилита массового построения паспортов
# (используется для метрик в пояснительной записке)
add_executable(triage_cli tools/triage_cli.cpp triage.h triage.cpp)
target_include_directories(triage_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(triage_cli PRIVATE Qt${QT_VERSION_MAJOR}::Core)

if(QT_VERSION_MAJOR EQUAL 6)
    qt_finalize_executable(Malwhipper)
endif()
