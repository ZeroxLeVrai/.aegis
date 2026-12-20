CC ?= gcc
CFLAGS ?= -O3 -march=native -flto

all: aegis_arc

aegis_arc: main.c kernels.c
	$(CC) $(CFLAGS) -std=c99 -Wall -Wextra -Wpedantic main.c kernels.c -o $@

bench: aegis_arc
	./aegis_arc --bench

bench-mixed: aegis_arc
	./aegis_arc --bench-mixed

clean:
	rm -f aegis_arc

.PHONY: all bench bench-mixed clean
