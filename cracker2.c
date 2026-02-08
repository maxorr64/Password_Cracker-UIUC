/**
 * password_cracker
 * CS 341 - Fall 2023
 */
#include "cracker1.h"
#include "format.h"
#include "utils.h"
#include "includes/queue.h"
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <string.h>
#include <stdbool.h>
#include <crypt.h>

#define MAX_SIZE 10000000
#define MAX_QUEUE_SIZE 10000000
#define UNKNOWN_SYMBOL '.'
#define SALT "xx"

typedef struct Task {
    char* username;
    char* hash;
    char* password;
    int prefixLength;
    int unknownLength;
    long count;
    long startIndex;
} Task;

typedef enum SolveStatus {Solved, NotSolved, Cancelled, NoSolveNeeded } SolveStatus;
typedef struct Decrypt_Result {
    char* cracked;
    size_t hashes_computed;
    SolveStatus status;
} Decrypt_Result;

char* inputs[MAX_SIZE];
queue* task_queue;
//const char* salt = "xx";
char* solvedPassword = NULL;
int totalHashes = 0;
double totalCPUTime = 0.0;
pthread_mutex_t mutexResults;
pthread_barrier_t barrier;

Decrypt_Result decrypt(Task* task) {
    struct crypt_data cdata;
    cdata.initialized = 0;
    if(task->unknownLength == 0) {
        Decrypt_Result result = {
            .cracked = task->password,
            .hashes_computed = 0,
            .status = NoSolveNeeded
        };
        return result;
    }
    size_t hashes = 0;
    bool cancelled = false;
    do
    {
        pthread_mutex_lock(&mutexResults);
        if(solvedPassword) {
            pthread_mutex_unlock(&mutexResults);
            cancelled = true;
            break;
        }
        pthread_mutex_unlock(&mutexResults);
        hashes++;
        char* hashed = crypt_r(task->password, SALT, &cdata);
        if(strcmp(hashed, task->hash) == 0) {
            Decrypt_Result result = {
                .cracked = task->password,
                .hashes_computed = hashes,
                .status = Solved
            };
            return result;
        }
    } while (task->count-- > 1 && incrementString(&task->password[task->prefixLength]));
    
    Decrypt_Result result = {
        .cracked = NULL,
        .hashes_computed = hashes,
        .status = NotSolved
    };
    if(cancelled) {
        result.status = Cancelled;
    }
    return result;
}

void split_strings(char* str, char** strings) {
    char* username;
    char* password;
    char* hash;
    username = str;
    hash = strchr(username, ' ');
    if(hash == NULL) {
        strings = NULL;
        return;
    }
    *hash = '\0';
    hash++;
    password = strchr(hash, ' ');
    if(password == NULL)
    {
        strings = NULL; 
        return;
    }
    *password = '\0';
    password++;
    *strings = username;
    *(strings+1) = hash;
    *(strings+2) = password;
}

void submit_task(char** strings, size_t thread_count) {
    char* password = strings[2];
    int prefixLength = getPrefixLength(password);
    int unknownLength = strlen(password) - prefixLength;
    for(size_t i=0; i<thread_count; i++) {
        Task* task = malloc(sizeof(Task));
        getSubrange(unknownLength, thread_count, i + 1,
                 &task->startIndex, &task->count);
        task->username = strdup(strings[0]);
        task->hash = strdup(strings[1]);
        task->password = strdup(strings[2]);
        task->prefixLength = prefixLength;
        task->unknownLength = unknownLength;
        setStringPosition(&task->password[task->prefixLength], task->startIndex);
        queue_push(task_queue, task);
    }
}

void delete_task(Task* task) {
    free(task->username);
    free(task->hash);
    free(task->password);
    free(task);
}

void create_input() {
    char buffer[BUFSIZ];
    size_t i = 0;
    while(fgets(buffer, sizeof(buffer), stdin) != NULL) {
        char* nullChar = strrchr(buffer, '\n');
        if(nullChar != NULL)
            *nullChar = '\0';
        inputs[i++] = strdup(buffer);
    }
    inputs[i] = NULL;
}

void destroy_input() {
    size_t i = 0;
    while(inputs[i]!=NULL) {
        free(inputs[i]);
        i++;
    }
}

void* start_thread(void* args) {
    int threadId = (int)(long)args;
    double start, end;
    while(true) {
        Task* task;
        task = queue_pull(task_queue);
        if(task == NULL)
            break;
        v2_print_thread_start(threadId, task->username, task->startIndex, task->password);
        start = getThreadCPUTime();
        Decrypt_Result result = decrypt(task);
        end = getThreadCPUTime();
        int didISolve = 0;
        if(result.status == NoSolveNeeded) {
            pthread_mutex_lock(&mutexResults);
            if(solvedPassword == NULL) {
                solvedPassword = strdup(result.cracked);
                didISolve = 1;
            }
            pthread_mutex_unlock(&mutexResults);
        } else if(result.status == Solved) {
            pthread_mutex_lock(&mutexResults);
            if(solvedPassword != NULL) {
                printf("this shouldn't happen\n");
            }
            solvedPassword = strdup(result.cracked);
            didISolve = 1;
            pthread_mutex_unlock(&mutexResults);
        }
        double CPU_time = (double) (end-start);
        pthread_mutex_lock(&mutexResults);
        totalHashes += result.hashes_computed;
        totalCPUTime += CPU_time;
        pthread_mutex_unlock(&mutexResults);
        v2_print_thread_result(threadId, result.hashes_computed, didISolve);
        delete_task(task);
        pthread_barrier_wait(&barrier);
    }
    return NULL;
}

int start(size_t thread_count) {
    pthread_mutex_init(&mutexResults, NULL);
    pthread_barrier_init(&barrier, NULL, thread_count+1);
    pthread_t thread_pool[thread_count];
    int num_failed = 0;
    int num_recovered = 0;
    task_queue = queue_create(MAX_QUEUE_SIZE);
   
    for(size_t i = 0; i < thread_count; i++) {
        if(pthread_create(&thread_pool[i], NULL, &start_thread, (void*)(long)(i+1)) != 0) {
            perror("Failed to create");
        }
    }
    create_input();

    char** pTaskStr = inputs;
    while(*pTaskStr != NULL) {
        char* strings[3];
        split_strings(*pTaskStr, strings);
        double start = getCPUTime();
        v2_print_start_user(strings[0]);
        submit_task(strings, thread_count);
        pthread_barrier_wait(&barrier);
        double end = getCPUTime();
        v2_print_summary(
            strings[0],
            solvedPassword,
            totalHashes,
            end-start,
            totalCPUTime,
            solvedPassword == NULL);
        pthread_mutex_lock(&mutexResults);
        if(solvedPassword) {
            num_recovered++;
            free(solvedPassword);
            solvedPassword = NULL;
        }
        else
            num_failed++;
        totalHashes = 0;
        totalCPUTime = 0.0;
        pthread_mutex_unlock(&mutexResults);
        pTaskStr++;
    }

    for(size_t i = 0; i < thread_count; i++) {
        queue_push(task_queue, NULL);
    }

    for(size_t i = 0; i < thread_count; i++) {
        if(pthread_join(thread_pool[i], NULL) != 0) {
            perror("Failed to join");
        }
    }
    
    v1_print_summary(num_recovered, num_failed);
    destroy_input();    
    queue_destroy(task_queue);
    pthread_mutex_destroy(&mutexResults);
    pthread_barrier_destroy(&barrier);
    return 0; // DO NOT change the return code since AG uses it to check if your
              // program exited normally
}
