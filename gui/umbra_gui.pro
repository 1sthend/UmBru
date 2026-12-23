# Umbra GUI - Qt Widgets front-end for build\\umbra.exe
#
# Build (Release):
#   qmake umbra_gui.pro
#   nmake
#
# The CLI is untouched: umbra_gui.exe --cli <args> forwards to umbra.exe.

QT += core gui widgets

TARGET = umbra_gui
TEMPLATE = app
CONFIG += c++11 warn_on release
CONFIG -= debug_and_release debug_and_release_target

DESTDIR = $$PWD/../build
RC_FILE = umbra.rc
RESOURCES += umbra.qrc

HEADERS += mainwindow.h
SOURCES += main.cpp mainwindow.cpp
