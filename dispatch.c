#include "dispatch.h"

#include <pcap.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>  

#include "analysis.h"

/*
* - Thread pool based dispatch:
* - sniff.c is what calls dispatch() per captured packet
* - dispatch() copies this packet into a heap allocated job struct and enques 
    this job onto the shared work queue.
* - There is a fixed pool of worker threads blocks on this queue
    and when a job becomes available it gets dequed and calls analyes() on it
* - on shutdown, the main thread stops and signals the workers
    and waits for them to drain and exit the queue.
*/

/*A node in the work queue: contains a pcap header and the packet */
struct packet_job {
  struct pcap_pkthdr header;   
  unsigned char* packet;       
  int verbose;
  struct packet_job* next;
};
/*singly linked list queue of jobs, which is protected by the queue mutex lock*/
static struct packet_job* job_head = NULL;
static struct packet_job* job_tail = NULL;
/*synchronisation primitives for the work queue*/
static pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  queue_cond  = PTHREAD_COND_INITIALIZER;
/*max number of worker threads */
#define NUM_WORKERS 4
static pthread_t workers[NUM_WORKERS];
/*actual number of workers */
static int worker_count = 0;

static int running = 1; /*set to 0 during the shutdwon*/


/*enqueue job at the end of the queue, and the caller must have the queue mutex*/
static void enqueue_job(struct packet_job* job) {
  job->next = NULL;
  if (job_tail == NULL) {
    job_head = job_tail = job;
  } else {
    job_tail->next = job;
    job_tail = job;
  }
}
/*
* dequeuing a job from the head of the queue
* returns NULL if the queue is empty
* again caller must have the queue mutex
*/
static struct packet_job* dequeue_job(void) {
  if (job_head == NULL) return NULL;
  struct packet_job* job = job_head;
  job_head = job_head->next;
  if (job_head == NULL) {
    job_tail = NULL;
  }
  return job;
}

/* - Worker thread function
* - Each single worker: 
* - waits untill a job becomes avalibale in the queue (or shutdown happens)
* - calls analyse() on this
* - frees the memory of the job
* - repeats this untill runnig is 0 this and the queue is empty
*/
static void* worker_thread(void* arg){
  (void)arg;

  while (1){
    pthread_mutex_lock(&queue_mutex);

    /*wait for a job while the dispatcher is running adn the queue is empty */
    while (job_head == NULL && running) {
      pthread_cond_wait(&queue_cond, &queue_mutex);
    }
    /*if no pending jobs exist and we are shutting down then exit*/
    if (!running && job_head == NULL) {
      pthread_mutex_unlock(&queue_mutex);
      break;
    }

    struct packet_job *job = dequeue_job();
    pthread_mutex_unlock(&queue_mutex);

    if (job != NULL){
      /* Proccess the packet in the worker thread*/
      analyse(&job->header, job->packet, job->verbose);

      /*Free the allocated packet and job struct in the heap*/
      free(job->packet);
      free(job);
    }
  }

  return NULL;
}

/*
* - initialising the dispatch and the worker threads 
* num of thread: is thr requested number of threads or is capped at the NUM_WORKERS
*/
void dispatch_init(int num_threads){
  if (num_threads <= 0 || num_threads > NUM_WORKERS) {
    num_threads = NUM_WORKERS;
  }

  worker_count = num_threads;

  running = 1;
  for(int i = 0; i < worker_count; i++){
    pthread_create(&workers[i], NULL, worker_thread, NULL);
  }
}

/*
* - shut down the dispatch: 
* - make worker threads to stop after emptying the queue.
* - wake all the sleeping workers and join them together
* - free any remaining jobs if any
*/
void dispatch_shutdown(void){
  pthread_mutex_lock(&queue_mutex);
  running = 0;
  pthread_cond_broadcast(&queue_cond);
  pthread_mutex_unlock(&queue_mutex);

  /*wait for all worker threads to exit*/
  for (int i = 0; i < worker_count; i++){
    pthread_join(workers[i], NULL);
  }

  /*free any leftover jobs*/
  struct packet_job* job;
  while ((job = dequeue_job()) != NULL) {
    free(job->packet);
    free(job);
  }
}
/*
* entry point called from the pcap callback in the sniff.c
* for each captured packet this is called in the main/sniffer
* enqueues a job for a worker thread
*/
void dispatch(struct pcap_pkthdr *header,
              const unsigned char *packet,
              int verbose) {
  /*allocate a job struct on the heap */
  struct packet_job* job = malloc(sizeof(struct packet_job));
  if (!job){
    return;
  }

  /* copy the captured packets header and its payload*/
  job->header = *header;
  job->packet = malloc(header->caplen);
  if (!job->packet){
    free(job);
    return;
  }
  memcpy(job->packet, packet, header->caplen);

  job->verbose = verbose;

  /*Enqueue the job and wake one sleeping worker*/
  pthread_mutex_lock(&queue_mutex);
  enqueue_job(job);
  pthread_cond_signal(&queue_cond);   
  pthread_mutex_unlock(&queue_mutex);
}
