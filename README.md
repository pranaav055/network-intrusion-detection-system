# Network Intrusion Detection System

A compact C-based network intrusion detection system that captures live packets, dispatches them through a worker-thread pipeline, and reports suspicious traffic patterns from the terminal.

This is an independent systems project inspired by an operating systems and networking specification. It has been rebuilt and documented as a portfolio project, with no bundled packet captures, private logs, generated binaries, or machine-specific files.

## Tech Stack

- C
- POSIX threads
- libpcap
- GNU Make
- Valgrind-compatible native debugging workflow

## Features

- Live packet capture from a selected network interface using libpcap.
- Thread-pool dispatcher that copies packets into a shared work queue for concurrent analysis.
- TCP SYN counting with unique source IP tracking for basic SYN-flood indicators.
- ARP reply counting for cache-poisoning indicators.
- HTTP host-header checks for configured blacklist domains.
- Verbose packet-dump mode for debugging captured traffic.
- Graceful `Ctrl+C` shutdown that drains queued work before printing the final report.

## Architecture Overview

- `main.c` parses command-line options and starts the sniffer.
- `sniff.c` owns the libpcap capture loop, signal handling, and final report output.
- `dispatch.c` implements the bounded worker pool and packet job queue.
- `analysis.c` inspects Ethernet, ARP, IPv4, TCP, and HTTP payload data, updating shared counters behind a mutex.
- Header files expose the small module interfaces between capture, dispatch, and analysis.

## Build

Install `libpcap` development headers first, then build with:

```sh
make
```

The executable is written to:

```sh
build/idsniff
```

## Run

Packet capture usually requires elevated privileges:

```sh
sudo ./build/idsniff -i <interface>
```

Enable verbose packet output with:

```sh
sudo ./build/idsniff -i <interface> -v
```

Stop capture with `Ctrl+C`; the program drains pending packet jobs and prints an intrusion detection summary.

## Testing Summary

The project is designed for manual and systems-level testing with controlled traffic generation:

- Build verification with `make`.
- Live-interface smoke testing with a known network interface.
- Functional checks using controlled SYN, ARP, and HTTP traffic.
- Shutdown checks to confirm queued work is processed before the report is printed.

No real packet captures or private traffic logs are committed to this repository.

## Valgrind And Memory Safety

The dispatcher copies each captured packet into heap-owned job memory before worker processing, then frees both the packet buffer and job object after analysis. The shutdown path joins worker threads and frees any remaining queued jobs.

Suggested memory-safety check:

```sh
sudo valgrind --leak-check=full ./build/idsniff -i <interface>
```

## CV Summary

- Built a C network intrusion detection prototype using libpcap and POSIX threads.
- Implemented concurrent packet dispatch with mutexes, condition variables, and graceful shutdown.
- Analysed Ethernet, ARP, IPv4, TCP, and HTTP packet fields for suspicious traffic indicators.
- Practised systems debugging, memory-safety validation, and low-level network programming in C.
