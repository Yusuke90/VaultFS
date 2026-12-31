CC = gcc
CFLAGS = -Wall -Wextra -std=gnu11 -g
CPPFLAGS = -Iinclude $(shell pkg-config --cflags fuse3)
LDLIBS = $(shell pkg-config --libs fuse3) -lcrypto

TARGET = vaultfs
SRC = $(wildcard src/*.c)
HEADERS = $(wildcard include/*.h)

all: $(TARGET)

$(TARGET): $(SRC) $(HEADERS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(SRC) -o $(TARGET) $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
