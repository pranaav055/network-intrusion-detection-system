#include "analysis.h"

#include <netinet/in.h> 
#include <pcap.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <stdint.h> 
#include <stdlib.h>
#include <string.h>
#include <pthread.h> 

/*
*global state of analysis and is protected by the use of analysis_mutex
*/

static pthread_mutex_t analysis_mutex = PTHREAD_MUTEX_INITIALIZER;

/*count of total number of SYN packets seen*/
static unsigned long syn_count = 0; 
unsigned long get_syn_count(void){
  return syn_count;
}
/*count of total number of ARP replies seen*/
static unsigned long arp_reply_count = 0;
unsigned long get_arp_reply_count(void){
  return arp_reply_count;
}
/*counter of blacklist violations*/
static unsigned long total_blacklist_violation = 0;
unsigned long get_total_blacklist_violation(void){
  return total_blacklist_violation;
}
/*count of http requests to google.co.uk*/
static unsigned long google_count = 0;
unsigned long get_google_count(void){
  return google_count;
}
/*counter of http requests to facebook.com*/
static unsigned long facebook_count = 0;
unsigned long get_facebook_count(void){
  return facebook_count;
}
/*
* dynamic array of SYN source IP addresses which we use to count unique IPs
*/
static uint32_t* syn_source = NULL;
static size_t syn_source_count = 0;
static size_t syn_source_capacity = 0;
/*
* append a source IP address to the SYN source array if valid amout of capacity
* grow the array when not enough capacity
* this fucntion is always called around an analysis_mutex held
*/
static void record_syn_source(uint32_t packet_raw){
  /*
  * if full capacity either:
  * - if capacity is 0 allocated array to hold 16 source IP addresses and append IP
  * - if capaciy is full increase capaity by double and reallocate array and append IP
  */
  if (syn_source_count == syn_source_capacity){
    size_t new_capacity; 
    if(syn_source_capacity == 0){
      new_capacity = 16;
      syn_source = (uint32_t*) malloc(new_capacity * sizeof(uint32_t));
      syn_source[syn_source_count] = packet_raw;
      syn_source_count += 1;
      syn_source_capacity = new_capacity;
    }
    else{
      new_capacity = syn_source_capacity * 2;
      syn_source = (uint32_t*) realloc(syn_source, new_capacity*sizeof(uint32_t));
      syn_source[syn_source_count] = packet_raw;
      syn_source_count += 1;
      syn_source_capacity = new_capacity;
    }
  }
  else{
    syn_source[syn_source_count] = packet_raw;
    syn_source_count += 1;
  }
}

/*
* count how many unique IP addresses appear in syn_source array
* only called after all worker threads have finished hence no need to lock here
*/
size_t get_unique_syn_ip_source(void){
  size_t i, j;
  size_t count = 0;
  for(i=0; i<syn_source_count; i++){
    int seen_before = 0;
    for(j=0; j<i; j++){
      if(syn_source[j] == syn_source[i]){
        seen_before = 1;
        break;
      }
    }
    if(!seen_before){
      count += 1;
    }
    
  }
  return count;
}
/*
* Main packet analysis function
* called by worker threads in the dispatch.c file
* it does the following: 
* - ARP reply detection/stats
* - TCP SYN packet detection and stats
* - HTTP host header inspection to see if its a blacklisted URL and stats
*/
void analyse(struct pcap_pkthdr *header,
             const unsigned char *packet,
             int verbose) {
  struct ether_header* eth = (struct ether_header *) packet;
  uint16_t eth_type = ntohs(eth->ether_type);

  if (eth_type == ETHERTYPE_ARP){
    struct ether_arp* arp = (struct ether_arp *) (packet + sizeof(struct ether_header));
    if(ntohs(arp->ea_hdr.ar_op) == ARPOP_REPLY){
      pthread_mutex_lock(&analysis_mutex);
      arp_reply_count++;
      pthread_mutex_unlock(&analysis_mutex);
      if(verbose){
        fprintf(stdout, "Detected ARP reply\n");
      }
    }
  }
  // IPv4 packet and could be TCP plus HTTP header blacklisted
  else if (eth_type == ETHERTYPE_IP){
    struct iphdr* ip = (struct iphdr *) (packet + sizeof(struct ether_header));
    if (verbose){
      fprintf(stdout, "Got IP packet, proto=%d, ihl=%d\n", ip->protocol, ip->ihl);
    }
    if (ip->protocol == IPPROTO_TCP){
      int ip_hdr_len = ip->ihl * 4;
      struct tcphdr* tcp = (struct tcphdr* ) (((unsigned char*) ip) + ip_hdr_len);
      
      //blacklisted url detection (http request )
      if (ntohs(tcp->th_dport) == 80){
        int tcp_hdr_len = tcp->th_off * 4;
        unsigned char * payload = (unsigned char *)tcp + tcp_hdr_len;
        
        int l2_len = sizeof(struct ether_header);
        int headers_total = l2_len + ip_hdr_len + tcp_hdr_len;
        int payload_len = header->caplen - headers_total;
        if (payload_len > 0){
          if (verbose){
            fprintf(stdout, "HTTP candidate: dst port=%u, payload_len=%d\n", ntohs(tcp->th_dport), payload_len);
          }
          char http_buf[1024];
          int copy_len = 1023;
          if (payload_len < 1023){
            copy_len = payload_len;
          }
          memcpy(http_buf, payload, copy_len);
          http_buf[copy_len] = '\0';

          struct in_addr src_addr;
          struct in_addr dst_addr;
          src_addr.s_addr = ip->saddr;
          dst_addr.s_addr = ip->daddr;
          
          // update the counters under the mutex lock
          if (strstr(http_buf, "Host: www.google.co.uk") != NULL){
            pthread_mutex_lock(&analysis_mutex);
            total_blacklist_violation++;
            google_count++;
            pthread_mutex_unlock(&analysis_mutex);

            printf("==============================\n");
            printf("Blacklisted URL violation detected\n");
            printf("Source IP address: %s\n", inet_ntoa(src_addr));
            printf("Destination IP address: %s (google)\n", inet_ntoa(dst_addr));
            printf("==============================\n");
          }
          else if(strstr(http_buf, "Host: www.facebook.com") != NULL){
            pthread_mutex_lock(&analysis_mutex);
            total_blacklist_violation++;
            facebook_count++;
            pthread_mutex_unlock(&analysis_mutex);

            printf("==============================\n");
            printf("Blacklisted URL violation detected\n");
            printf("Source IP address: %s\n", inet_ntoa(src_addr));
            printf("Destination IP address: %s (facebook)\n", inet_ntoa(dst_addr));
            printf("==============================\n");
          }
        }

      }
      // flodding of SYN packets detection
      if (tcp->th_flags == TH_SYN){
        struct in_addr src;
        src.s_addr = ip->saddr;
        
        pthread_mutex_lock(&analysis_mutex);
        syn_count++;
        record_syn_source(src.s_addr);
        pthread_mutex_unlock(&analysis_mutex);
        if (verbose){
          fprintf(stdout, "Deteced SYN packet\n");
          fprintf(stdout, "Total SYN count so far: %lu\n", syn_count);
          fprintf(stdout, "Source IP: %s\n", inet_ntoa(src));
        }
      }
    }
  }
}
