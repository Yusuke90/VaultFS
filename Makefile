CC = gcc
CFLAGS = -Wall -Wextra -std=gnu11 -g
CPPFLAGS = -Iinclude $(shell pkg-config --cflags fuse3)
LDLIBS = $(shell pkg-config --libs fuse3)

TARGET = vaultfs
SRC = src/main.c src/operations.c src/utils.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(SRC) -o $(TARGET) $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
