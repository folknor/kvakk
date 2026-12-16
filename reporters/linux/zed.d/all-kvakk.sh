#!/bin/sh
# zed runs every zedlet named all-* for every event; kvakk_linux.py keeps the
# classes kvakk takes and ignores the rest. Link this file into zed's zedlet
# directory and adjust the path to where kvakk_linux.py is installed.
exec /usr/local/lib/kvakk-linux/kvakk_linux.py zed
