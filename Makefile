CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
# dlopen needs -ldl on Linux with glibc < 2.34; harmless --as-needed no-op elsewhere.
LDLIBS = -ldl

# Install system-wide when run as root (sudo make install), per-user otherwise.
PREFIX ?= $(if $(filter 0,$(shell id -u)),/usr/local,$(HOME)/.local)
BINDIR ?= $(DESTDIR)$(PREFIX)/bin

TARGET = logparser
SRC = logparser.c

.PHONY: all check install uninstall clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDLIBS)

check:
	$(CC) $(CFLAGS) -fsyntax-only $(SRC)

install: $(TARGET)
	install -d "$(BINDIR)"
	install -m 755 $(TARGET) "$(BINDIR)/$(TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)"

clean:
	rm -f $(TARGET)
