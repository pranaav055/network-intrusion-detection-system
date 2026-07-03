#ifndef NIDS_DISPATCH_H
#define NIDS_DISPATCH_H

#include <pcap.h>

void dispatch(struct pcap_pkthdr *header, 
              const unsigned char *packet,
              int verbose);

void dispatch_init(int num_threads);
void dispatch_shutdown(void);

#endif
