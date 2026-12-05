#!/bin/sh
set -eu
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pthread -fsanitize=address,undefined -o /tmp/subnet-top-test tests/test.c $(pkg-config --cflags --libs libpcap ncursesw libnetfilter_conntrack)
ASAN_OPTIONS=detect_leaks=0 /tmp/subnet-top-test
python3 -m unittest discover -s tests -p 'test_*.py'
