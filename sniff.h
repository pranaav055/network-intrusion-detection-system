#ifndef NIDS_SNIFF_H
#define NIDS_SNIFF_H

void sniff(char *interface, int verbose);
void dump(const unsigned char *data, int length);

#endif
