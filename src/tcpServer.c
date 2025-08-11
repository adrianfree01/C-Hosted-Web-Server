/*
* HTTP Server in C
* This project is hosted on a Raspberry Pi 4B using Podman.
* The server is built with the C17 standard and uses OpenSSL for TLS support.
* The server serves static files from the /app/assets directory and uses certificates located in /app/certs.
* The server is designed to be simple and educational, demonstrating basic HTTPS handling in C.
* It is not intended for production use and lacks advanced features like error handling, logging, and security hardening.
* The server is built using the OpenSSL library for TLS support and pthreads for handling multiple client connections.
* The server listens on port 443 (HTTPS) and serves files from the /app/assets directory.
* The server responds to GET requests and serves files with appropriate MIME types.
* If a requested file is not found, it responds with a 404 Not Found error.
* If a request method other than GET is used, it responds with a 405 Method Not Allowed error.
* The server is designed to be simple and educational, demonstrating basic HTTPS handling in C
* Last Edited: 2025-08-07
* Adrian Freeman - adrianfree01@gmail.com 
*/
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <pthread.h>

#define PORT 443 //HTTPS
#define MAX 4096 //Maximum buffer size

/*
* thread_args structure to pass SSL and client file descriptor to thread
* This allows each thread to handle a client connection independently.
* Last Edited: 2025-08-07
*/
typedef struct {
    SSL *ssl;
    int client_fd;
} thread_args;


/*
* Initialize OpenSSL library
* SSL_load_error_strings() loads human-readable error messages for later use.
* OpenSSL_add_ssl_algorithms() registers the available SSL/TLS algorithms.
* Last Edited: 2025-08-07
*/
void init_openssl() {
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

/*
* Cleanup OpenSSL library
* EVP_cleanup() cleans up the OpenSSL library and frees allocated resources.
* Last Edited: 2025-08-07
*/
void cleanup_openssl() {
    EVP_cleanup();
}

/*
* Create and configure SSL context
* TLS_server_method() returns a pointer to a method structure for creating SSL/TLS servers.
* SSL_CTX_new() creates a new SSL_CTX object as a framework for TLS/SSL settings
* Last Edited: 2025-08-07
*/ 
SSL_CTX *create_context() {
    const SSL_METHOD *method = TLS_server_method();
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (!ctx) {
        perror("Unable to create SSL context");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    return ctx;
}

/*
* Configure SSL context with certificate and private key
* SSL_CTX_use_certificate_file() loads the server's certificate from a file.
* SSL_CTX_use_PrivateKey_file() loads the server's private key from a file.
* If either fails, it prints the error and exits.
* Last Edited: 2025-08-07
*/
void configure_context(SSL_CTX *ctx) {
    if (SSL_CTX_use_certificate_file(ctx, "/app/certs/fullchain1.pem", SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, "/app/certs/privkey1.pem", SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

/*
* SSL read with error checking
* This function wraps SSL_read and checks for errors.
* If SSL_read fails, it retrieves the error code using SSL_get_error
* and prints an appropriate error message.
* Last Edited: 2025-08-11
*/
int ssl_read_checked(SSL *ssl, char *buf, size_t size) {
    int r = SSL_read(ssl, buf, size - 1);
    if (r <= 0) {
        int err = SSL_get_error(ssl, r);
        if (err == SSL_ERROR_SSL) {
            unsigned long e = ERR_get_error();
            fprintf(stderr, "SSL read error: %s\n", ERR_reason_error_string(e));
        } else if (err == SSL_ERROR_ZERO_RETURN) {
            fprintf(stderr, "SSL connection closed by peer\n");
        } else {
            fprintf(stderr, "SSL_read failed: err=%d\n", err);
        }
        return -1; // Signal failure
    }
    buf[r] = '\0';
    return r; // Bytes read
}

/*
* SSL write with error checking
* This function wraps SSL_write and checks for errors.
* If SSL_write fails, it retrieves the error code using SSL_get_error
* and prints an appropriate error message.
* Last Edited: 2025-08-11
*/
int ssl_write_checked(SSL *ssl, const void *buf, size_t size) {
    int r = SSL_write(ssl, buf, size);
    if (r <= 0) {
        int err = SSL_get_error(ssl, r);
        fprintf(stderr, "SSL write error: %d\n", err);
        return -1;
    }
    return r;
}


/*
* Parse HTTP request
* This function extracts the HTTP method and path from the request buffer.
* It uses sscanf to parse the method and path, ensuring they fit within the provided buffer sizes.
* If parsing fails, it returns -1; otherwise, it returns 0.
* Last Edited: 2025-08-11
*/
int parse_http_request(const char *buf, char *method, size_t method_len,
                       char *path, size_t path_len) {
    if (sscanf(buf, "%7s %255s", method, path) != 2) {
        return -1;
    }
    return 0;
}

/*
* Send HTTP response
* This function constructs and sends an HTTP response with the given status,
* MIME type, and body content. It first sends the HTTP headers, followed by the body
* if the body length is greater than zero.
* Last Edited: 2025-08-11
*/
int send_http_response(SSL *ssl, const char *status, const char *mime,
                       const char *body, size_t body_len) {
    char header[256];
    int header_len = snprintf(header, sizeof(header),
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "\r\n", status, mime, body_len);

    if (ssl_write_checked(ssl, header, header_len) < 0) return -1;
    if (body_len > 0 && ssl_write_checked(ssl, body, body_len) < 0) return -1;

    return 0;
}
/*
* Serve static file
* This function constructs the full file path based on the requested path,
* opens the file, reads its content, determines the MIME type based on the file extension,
* and sends the appropriate HTTP response with the file content.
* If the file is not found, it sends a 404 Not Found response.
* Last Edited: 2025-08-11
*/
int serve_file(SSL *ssl, const char *path) {
    char fullpath[512];
    snprintf(fullpath, sizeof(fullpath), "/app/assets%s",
             strcmp(path, "/") == 0 ? "/index.html" : path);

    FILE *fp = fopen(fullpath, "r");
    if (!fp) {
        const char *msg = "<html><body><h1>404 Not Found</h1></body></html>";
        return send_http_response(ssl, "404 Not Found", "text/html",
                                  msg, strlen(msg));
    }

    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    rewind(fp);
    char *body = malloc(size + 1);
    fread(body, 1, size, fp);
    body[size] = '\0';
    fclose(fp);

    const char *ext = strrchr(fullpath, '.');
    const char *mime = "text/plain";
    if (ext) {
        if (strcmp(ext, ".html") == 0) mime = "text/html";
        else if (strcmp(ext, ".css") == 0) mime = "text/css";
        else if (strcmp(ext, ".js") == 0) mime = "application/javascript";
        else if (strcmp(ext, ".png") == 0) mime = "image/png";
        else if (strcmp(ext, ".jpg") == 0 || strcmp(ext, ".jpeg") == 0) mime = "image/jpeg";
        else if (strcmp(ext, ".gif") == 0) mime = "image/gif";
        else if (strcmp(ext, ".svg") == 0) mime = "image/svg+xml";
        else if (strcmp(ext, ".txt") == 0) mime = "text/plain";
        else if (strcmp(ext, ".json") == 0) mime = "application/json";
        else if (strcmp(ext, ".xml") == 0) mime = "application/xml";
        else if (strcmp(ext, ".pdf") == 0) mime = "application/pdf";
    }

    int result = send_http_response(ssl, "200 OK", mime, body, size);
    free(body);
    return result;
}



/*
* Serve HTTPS request
* This function reads the HTTPS request from the SSL connection,
* parses the HTTP method and path, and serves the requested file
* and sends a 200 OK response with the file content.
* Last Edited: 2025-08-11
*/
void serve_https(SSL *ssl) {
    char buf[MAX];
    if (ssl_read_checked(ssl, buf, sizeof(buf)) < 0)
        return; // Connection error, already logged

    printf("Request:\n%s\n", buf);

    char method[8], path[256];
    if (parse_http_request(buf, method, sizeof(method), path, sizeof(path)) < 0)
        return;

    if (strcmp(method, "GET") != 0) {
        send_http_response(ssl, "405 Method Not Allowed", "text/plain", "", 0);
        return;
    }

    serve_file(ssl, path);
}


/*
* Handle client connection in a separate thread
* This function is executed by each thread created for handling client connections.
* It reads the SSL object and client file descriptor from the thread arguments,
* serves the HTTPS request, and then cleans up by shutting down the SSL connection,
* freeing the SSL object, closing the client file descriptor, and exiting the thread.
* Last Edited: 2025-08-07
*/
void *handle_client(void *arg) {
    thread_args *args = (thread_args *)arg;
    SSL *ssl = args->ssl;
    int client_fd = args->client_fd;

    serve_https(ssl);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_fd);
    free(args);

    pthread_exit(NULL);
}

/*
* Main function to set up the HTTPS server
* It initializes OpenSSL, creates and configures the SSL context,
* creates a socket, binds it to the specified port, and listens for incoming connections.
* For each accepted connection, it creates a new SSL object, sets the file descriptor,
* and creates a new thread to handle the client connection.
* The server runs indefinitely, accepting and handling client connections in separate threads.
* Last Edited: 2025-08-07
*/
int main() {
    int sockfd;
    struct sockaddr_in addr;

    init_openssl();
    SSL_CTX *ctx = create_context();
    configure_context(ctx);

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    bind(sockfd, (struct sockaddr*)&addr, sizeof(addr));
    listen(sockfd, 5);

    printf("HTTPS server running on port %d...\n", PORT);

    while (1) {
        struct sockaddr_in client;
        socklen_t len = sizeof(client);
        int client_fd = accept(sockfd, (struct sockaddr*)&client, &len);

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);

        if (SSL_accept(ssl) <= 0) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(client_fd);
            continue;
        }

        thread_args *args = malloc(sizeof(thread_args));
        args->ssl = ssl;
        args->client_fd = client_fd;

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_client, args) != 0) {
            perror("Failed to create thread");
            SSL_shutdown(ssl);
            SSL_free(ssl);
            close(client_fd);
            free(args);
            continue;
        }

        pthread_detach(tid);  // Prevent memory leak
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    cleanup_openssl();
    return 0;
}
