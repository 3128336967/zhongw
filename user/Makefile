# QM_example: 用户态 QM.ko 对接完整示例
# 需要 C++17；-pthread 是因为 QM-对接头文件.h 内的 Snapshot 使用 std::thread。
#
#   make
#   make CXX=aarch64-linux-gnu-g++ CXXFLAGS="-std=c++17 -O2 -pthread -static" \
#        TARGET=QM_example_arm64
#
# Android NDK 的编译命令见 README_QM_example.md。

CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread
TARGET ?= QM_example

all: $(TARGET)

$(TARGET): QM_example.cpp QM-对接头文件.h QM_chan_shared.h
	$(CXX) $(CXXFLAGS) -o $@ QM_example.cpp

clean:
	rm -f $(TARGET)

.PHONY: all clean
