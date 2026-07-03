#ifndef NIDS_ANALYSIS_H
#define NIDS_ANALYSIS_H

#include <pcap.h>
#include <stddef.h>

void analyse(struct pcap_pkthdr *header,
              const unsigned char *packet,
              int verbose);

unsigned long get_syn_count(void);
size_t get_unique_syn_ip_source(void);
unsigned long get_arp_reply_count(void);

unsigned long get_total_blacklist_violation(void);
unsigned long get_google_count(void);
unsigned long get_facebook_count(void);

#endif
