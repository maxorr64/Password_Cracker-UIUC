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
} Task;

typedef struct Decrypt_Result {
    char* cracked;
    size_t hashes_computed;
    int status;
} Decrypt_Result;

char* inputs[MAX_SIZE];
queue* task_queue;
//const char* salt = "xx";

size_t num_recovered;
size_t num_failed;
pthread_mutex_t mutexNumRecovered;
pthread_mutex_t mutexNumFailed;

Decrypt_Result decrypt(Task* task) {
    struct crypt_data cdata;
    cdata.initialized = 0;
    if(task->unknownLength == 0) {
        pthread_mutex_lock(&mutexNumRecovered);
        num_recovered++;
        pthread_mutex_unlock(&mutexNumRecovered);
        Decrypt_Result result = {
            .cracked = task->password,
            .hashes_computed = 0,
            .status = 0
        };
        return result;
    }
    size_t hashes = 0;

    do
    {
        hashes++;
        char* hashed = crypt_r(task->password, SALT, &cdata);
        if(strcmp(hashed, task->hash) == 0) {
            pthread_mutex_lock(&mutexNumRecovered);
            num_recovered++;
            pthread_mutex_unlock(&mutexNumRecovered);
            Decrypt_Result result = {
                .cracked = task->password,
                .hashes_computed = hashes,
                .status = 0
            };
            return result;
        }
    } while (incrementString(&task->password[task->prefixLength]));
    
    pthread_mutex_lock(&mutexNumFailed);
    num_failed++;
    pthread_mutex_unlock(&mutexNumFailed);
    Decrypt_Result result = {
        .cracked = NULL,
        .hashes_computed = hashes,
        .status = 1
    };
    return result;
}

Task* split_string_into_task(char* str) {
    Task* task = malloc(sizeof(Task));
    task->username = str;
    task->hash = strchr(task->username, ' ');
    if(task->hash == NULL) {
        free(task);
        return NULL;
    }
    *task->hash = '\0';
    task->hash++;
    task->password = strchr(task->hash, ' ');
    if(task->password == NULL)
    {
        free(task);
        return NULL;
    }
    *task->password = '\0';
    task->password++;
    return task;
}

void submit_task(char* str) {
    Task* task = split_string_into_task(str);
    task->prefixLength = getPrefixLength(task->password);
    task->unknownLength = strlen(task->password) - task->prefixLength;
    setStringPosition(&task->password[task->prefixLength], 0);
    queue_push(task_queue, task);
}

void delete_task(Task* task) {
    free(task);
}

void create_tasks(char** strings) {
    size_t i = 0;
    while(strings[i] != NULL) {
        submit_task(strings[i]);
        i++;
    }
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
        v1_print_thread_start(threadId, task->username);
        start = getThreadCPUTime();
        Decrypt_Result result = decrypt(task);
        end = getThreadCPUTime();
        double CPU_time = (double) (end-start);
        v1_print_thread_result(threadId, task->username, 
                                result.cracked, result.hashes_computed,
                                CPU_time, result.status);
        delete_task(task);
    }
    return NULL;
}

int start(size_t thread_count) {
    pthread_mutex_init(&mutexNumRecovered, NULL);
    pthread_mutex_init(&mutexNumFailed, NULL);
    pthread_t thread_pool[thread_count];
    num_failed = 0;
    num_recovered = 0;
    task_queue = queue_create(MAX_QUEUE_SIZE);
   
    for(size_t i = 0; i < thread_count; i++) {
        if(pthread_create(&thread_pool[i], NULL, &start_thread, (void*)(long)(i+1)) != 0) {
            perror("Failed to create");
        }
    }
    create_input();
    create_tasks(inputs);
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
    pthread_mutex_destroy(&mutexNumRecovered);
    pthread_mutex_destroy(&mutexNumFailed);
    return 0; // DO NOT change the return code since AG uses it to check if your
              // program exited normally
}
