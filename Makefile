CC = gcc
CFLAGS = -Wall
LDLIBS = -lpcap
TARGET = tcp_capture

$(TARGET): tcp_capture.c myheader.h
	$(CC) $(CFLAGS) tcp_capture.c -o $(TARGET) $(LDLIBS)

clean:
	rm -f $(TARGET)
