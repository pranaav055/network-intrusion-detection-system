#include "sniff.h"

#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <netinet/if_ether.h>
#include <signal.h>

#include "dispatch.h"
#include "analysis.h"

/*
* Global pcap handle so that the SIGINT handler can break out fo the pcap loop()
* Only accessed in the main (sniffer) thread and the signal handler.
*/
static pcap_t *pcap_handle_global = NULL;

/*
 * SIGINT handler: called when the user presses Ctrl+C.
 * We don't exit here; instead we ask libpcap to break out of pcap_loop().
 * The main thread will then:
 *   - stop sniffing,
 *   - shut down the dispatcher (so worker threads drain the queue),
 *   - print the final intrusion report,
 *   - clean up and exit.
 */

static void handle_sigint(int sig) {
  (void)sig;  
  if (pcap_handle_global != NULL) {
    pcap_breakloop(pcap_handle_global);
  }
}

/*
 * libpcap callback function.
 * This is called by pcap_loop() in the main/sniffer thread for each captured
 * packet. It does *not* analyse the packet directly, but enqueues it into
 * the thread pool via dispatch(), so worker threads can process packets
 * in parallel.
 */

static void pcap_callback(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
  int verbose = *(int *)user;
  if (verbose) {
    dump(bytes, h->len);
  }
  /* Hand the packet off to the dispatcher (thread pool) */
  dispatch((struct pcap_pkthdr *)h, bytes, verbose);
}
/*
 * Application main sniffing loop.
 *
 * Responsibilities:
 *   - open the specified interface for capture,
 *   - install SIGINT handler,
 *   - initialise the dispatcher (thread pool),
 *   - run pcap_loop() to capture packets,
 *   - on exit (e.g. Ctrl+C), shut down dispatch and print the final report.
 */
void sniff(char *interface, int verbose) {
  
  char errbuf[PCAP_ERRBUF_SIZE];

  /*
   * Open the specified network interface for packet capture.
   *  - snapshot length: 4096 bytes
   *  - promiscuous mode: 1 (enabled)
   *  - read timeout: 1000 ms
   */
  pcap_t *pcap_handle = pcap_open_live(interface, 4096, 1, 1000, errbuf);
  if (pcap_handle == NULL) {
    fprintf(stderr, "Unable to open interface %s\n", errbuf);
    exit(EXIT_FAILURE);
  } else {
    printf("SUCCESS! Opened %s for capture\n", interface);
  }
  
  /* Make the handle visible to the SIGINT handler */
  pcap_handle_global = pcap_handle;
  /* Install SIGINT handler so Ctrl+C stops pcap_loop() cleanly */
  signal(SIGINT, handle_sigint);
  /*Initialise thread pool / dispatcher with 4 worker threads */
  dispatch_init(4);

   /*
   * Start the capture loop.
   * pcap_loop will:
   *   - return -1 on error,
   *   - return PCAP_ERROR_BREAK (typically -2) if pcap_breakloop() was called,
   *   - otherwise only returns when count packets have been captured.
   * We pass -1 for "count" to capture indefinitely until interrupted.
   */
  int ret = pcap_loop(pcap_handle, -1, pcap_callback, (u_char *)&verbose);
  if (ret == -1) {
    /* Real error; PCAP_ERROR_BREAK is not treated as an error */
    fprintf(stderr, "pcap_loop error: %s\n", pcap_geterr(pcap_handle));
  }
  /*
   * We are done capturing packets (either due to Ctrl+C or an error).
   * Now shut down the dispatcher:
   *   - signal workers to stop after draining the queue,
   *   - join all worker threads,
   *   - free any leftover jobs.
   * After this, analysis.c's global counters are stable and can be reported.
   */
  dispatch_shutdown();

  /* Final intrusion detection summary report */
  printf("\nIntrusion Detection Report:\n");
  printf("%lu SYN packets detected from %zu different IPs (syn attack)\n", get_syn_count(), get_unique_syn_ip_source());
  printf("%lu ARP responses (cache poisoning)\n", get_arp_reply_count());
  printf("%lu URL Blacklist violations (%lu google and %lu facebook)\n", get_total_blacklist_violation(), get_google_count(), get_facebook_count());

   /* Clean up libpcap */
  pcap_close(pcap_handle);
  pcap_handle_global = NULL;

}

// Utility/Debugging method for dumping raw packet data
void dump(const unsigned char *data, int length) {
  unsigned int i;
  static unsigned long pcount = 0;
  // Decode Packet Header
  struct ether_header *eth_header = (struct ether_header *) data;
  printf("\n\n === PACKET %ld HEADER ===", pcount);
  printf("\nSource MAC: ");
  for (i = 0; i < 6; ++i) {
    printf("%02x", eth_header->ether_shost[i]);
    if (i < 5) {
      printf(":");
    }
  }
  printf("\nDestination MAC: ");
  for (i = 0; i < 6; ++i) {
    printf("%02x", eth_header->ether_dhost[i]);
    if (i < 5) {
      printf(":");
    }
  }
  printf("\nType: %hu\n", eth_header->ether_type);
  printf(" === PACKET %ld DATA == \n", pcount);
  // Decode Packet Data (Skipping over the header)
  int data_bytes = length - ETH_HLEN;
  const unsigned char *payload = data + ETH_HLEN;
  const static int output_sz = 20; // Output this many bytes at a time
  while (data_bytes > 0) {
    int output_bytes = data_bytes < output_sz ? data_bytes : output_sz;
    // Print data in raw hexadecimal form
    for (i = 0; i < output_sz; ++i) {
      if (i < output_bytes) {
        printf("%02x ", payload[i]);
      } else {
        printf ("   "); // Maintain padding for partial lines
      }
    }
    printf ("| ");
    // Print data in ascii form
    for (i = 0; i < output_bytes; ++i) {
      char byte = payload[i];
      if (byte > 31 && byte < 127) {
        // Byte is in printable ascii range
        printf("%c", byte);
      } else {
        printf(".");
      }
    }
    printf("\n");
    payload += output_bytes;
    data_bytes -= output_bytes;
  }
  pcount++;
}
