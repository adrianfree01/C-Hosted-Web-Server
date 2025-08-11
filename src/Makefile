CFLAGS = -Wall -g
LDFLAGS = -lssl -lcrypto -pthread

all: tcpServer

tcpServer: tcpServer.o
	$(CC) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $<

clean:
	rm -f tcpServer *.o