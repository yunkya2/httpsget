/*
 * Copyright (c) 2025 Yuichi Nakamura (@yunkya2)
 *
 * The MIT License (MIT)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <ctype.h>
#include "ssl.h"
#include "iconv_mini.h"
#ifdef __human68k__
#include <x68k/dos.h>
#include <x68k/iocs.h>
#endif

#ifndef SOCK_STREAM_TLS
#define SOCK_STREAM_TLS     (SOCK_STREAM + 8)
#endif

uint8_t request[65536];
uint8_t response[65536 * 8];

/*
 * Shift_JISの文字かどうかを判定
 */
int is_sjis_lead_byte(unsigned char c) {
    return ((c >= 0x81 && c <= 0x9F) || (c >= 0xE0 && c <= 0xFC));
}

/*
 * ブロック要素のHTMLタグかどうかを判定
 */
int is_block_element(const char *tag_start) {
    const char *block_tags[] = {
        "<div", "<p", "<h1", "<h2", "<h3", "<h4", "<h5", "<h6",
        "<ul", "<ol", "<li", "<dl", "<dt", "<dd", 
        "<table", "<tr", "<td", "<th", "<thead", "<tbody", "<tfoot",
        "<article", "<section", "<header", "<footer", "<nav", "<aside",
        "<blockquote", "<pre", "<address", "<hr", "<br",
        "</div>", "</p>", "</h1>", "</h2>", "</h3>", "</h4>", "</h5>", "</h6>",
        "</ul>", "</ol>", "</li>", "</dl>", "</dt>", "</dd>",
        "</table>", "</tr>", "</td>", "</th>", "</thead>", "</tbody>", "</tfoot>",
        "</article>", "</section>", "</header>", "</footer>", "</nav>", "</aside>",
        "</blockquote>", "</pre>", "</address>", "</hr>", "</br>",
        NULL
    };
    
    int i;
    for (i = 0; block_tags[i] != NULL; i++) {
        int len = strlen(block_tags[i]);
        if (strncmp(tag_start, block_tags[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * 簡単なHTMLパース処理（Shift_JIS対応）
 * HTMLタグを除去してプレーンテキストを抽出
 */
void parse_html(char *html_content, int sjis_mode) {
    unsigned char *src = (unsigned char*)html_content;
    unsigned char *dst = (unsigned char*)html_content;
    int in_tag = 0;
    int in_script = 0;
    int in_style = 0;
    int consecutive_spaces = 0;
    unsigned char *tag_start = NULL;
    
    while (*src) {
        if (sjis_mode) {
            // Shift_JISの2バイト文字の処理
            if (is_sjis_lead_byte(*src) && *(src + 1)) {
                if (!in_tag && !in_script && !in_style) {
                    *dst++ = *src;
                    *dst++ = *(src + 1);
                    consecutive_spaces = 0;
                }
                src += 2;
                continue;
            }
        } else {
            // UTF-8のマルチバイト文字の処理
            if (*src & 0x80) {
                if (!in_tag && !in_script && !in_style) {
                    *dst++ = *src;
                    consecutive_spaces = 0;
                }
                src++;
                continue;
            }
        }

        // スクリプトタグの検出
        if (!in_tag && strncmp((char*)src, "<script", 7) == 0) {
            in_script = 1;
            in_tag = 1;
            tag_start = src;
            src += 7;
            continue;
        } else if (in_script && strncmp((char*)src, "</script>", 9) == 0) {
            in_script = 0;
            in_tag = 0;
            src += 9;
            continue;
        }
        
        // スタイルタグの検出
        if (!in_tag && strncmp((char*)src, "<style", 6) == 0) {
            in_style = 1;
            in_tag = 1;
            tag_start = src;
            src += 6;
            continue;
        } else if (in_style && strncmp((char*)src, "</style>", 8) == 0) {
            in_style = 0;
            in_tag = 0;
            src += 8;
            continue;
        }
        
        // タグの開始
        if (*src == '<' && !in_script && !in_style) {
            in_tag = 1;
            tag_start = src;
        }
        // タグの終了
        else if (*src == '>' && in_tag && !in_script && !in_style) {
            in_tag = 0;
            
            // ブロック要素の場合は改行を追加
            if (tag_start && is_block_element((char*)tag_start)) {
                // 直前が改行でない場合のみ改行を追加
                if (dst > (unsigned char*)html_content && *(dst - 1) != '\n') {
                    *dst++ = '\n';
                    consecutive_spaces = 0;
                }
            }
            
            src++;
            continue;
        }
        
        // タグ内はスキップ
        if (in_tag || in_script || in_style) {
            src++;
            continue;
        }

        if (*src == '&') {
            // よく使われる実体参照の変換テーブル
            const struct {
                const char *entity;
                int len;
                const char *replacement;
                int replacement_len;
            } entities[] = {
                {"&lt;", 4, "<", 1},
                {"&gt;", 4, ">", 1},
                {"&amp;", 5, "&", 1},
                {"&quot;", 6, "\"", 1},
                {"&apos;", 6, "'", 1},
                {"&laquo;", 7, "<<", 2},
                {"&raquo;", 7, ">>", 2},
                {"&nbsp;", 6, " ", 1},               // 改行なしスペース
                {"&copy;", 6, "\xC2\xA9", 2},        // copyright symbol (U+00A9)
                {"&reg;", 5, "\xC2\xAE", 2},         // registered trademark symbol (U+00AE)
                {"&trade;", 7, "\xE2\x84\xA2", 3},   // trademark symbol (U+2122)
                {"&yen;", 5, "\xC2\xA5", 2},         // yen sign (U+00A5)
                {"&euro;", 6, "\xE2\x82\xAC", 3},    // euro sign (U+20AC)
                {"&pound;", 7, "\xC2\xA3", 2},       // pound sign (U+00A3)
                {"&cent;", 6, "\xC2\xA2", 2},        // cent sign (U+00A2)
                {"&deg;", 5, "\xC2\xB0", 2},         // degree sign (U+00B0)
                {NULL, 0, NULL, 0}
            };

            // よく使われる実体参照を変換
            int found = 0;
            for (int i = 0; entities[i].entity != NULL; i++) {
                if (strncmp((char *)src, entities[i].entity, entities[i].len) == 0) {
                    for (int j = 0; j < entities[i].replacement_len; j++) {
                        *dst++ = entities[i].replacement[j];
                    }
                    src += entities[i].len;
                    found = 1;
                    break;
                }
            }
            if (found) {
                continue;
            }

            if (src[1] == '#') {
                // 数値文字参照 &#nnn; または &#xhex;
                char *end_ptr;
                unsigned long code;
                if (src[2] == 'x' || src[2] == 'X') {
                    // 16進数
                    code = strtoul((char *)src + 3, &end_ptr, 16);
                } else {
                    // 10進数
                    code = strtoul((char *)src + 2, &end_ptr, 10);
                }

                if (*end_ptr == ';' && code > 0) {
                    // UTF-8文字をバイト列に変換
                    if (code < 0x80) {
                        // 1バイト文字 (ASCII)
                        *dst++ = (char)code;
                    } else if (code < 0x800) {
                        // 2バイト文字
                        *dst++ = (char)(0xC0 | (code >> 6));
                        *dst++ = (char)(0x80 | (code & 0x3F));
                    } else if (code < 0x10000) {
                        // 3バイト文字
                        *dst++ = (char)(0xE0 | (code >> 12));
                        *dst++ = (char)(0x80 | ((code >> 6) & 0x3F));
                        *dst++ = (char)(0x80 | (code & 0x3F));
                    } else if (code < 0x110000) {
                        // 4バイト文字
                        *dst++ = (char)(0xF0 | (code >> 18));
                        *dst++ = (char)(0x80 | ((code >> 12) & 0x3F));
                        *dst++ = (char)(0x80 | ((code >> 6) & 0x3F));
                        *dst++ = (char)(0x80 | (code & 0x3F));
                    } else {
                        // 無効なコードポイント
                        *dst++ = '?';
                    }
                    src = (uint8_t *)end_ptr + 1;
                } else {
                    // 無効な数値文字参照はそのまま
                    *dst++ = *src++;
                }
            } else {
                // 未知の実体参照はそのまま
                *dst++ = *src++;
            }
        } else {
            if (isspace(*src)) {
                // 連続する空白文字を1つのスペースに変換
                if (!consecutive_spaces) {
                    *dst++ = ' ';
                    consecutive_spaces = 1;
                }
                src++;
            } else {
                *dst++ = *src++;
                consecutive_spaces = 0;
            }
        }
    }

    *dst = '\0';
}

/*
 * HTTPレスポンスからヘッダーとボディを分離
 */
char* extract_html_body(char *response) {
    char *body = strstr(response, "\r\n\r\n");
    if (body) {
        return body + 4;
    }
    
    body = strstr(response, "\n\n");
    if (body) {
        return body + 2;
    }
    
    return response;
}

/****************************************************************************/

#ifndef GIT_REPO_VERSION
#define GIT_REPO_VERSION "unknown"
#endif

void help(const char *name)
{
    printf(
        "httpsget.x - HTTPS simple client for X68000 version " GIT_REPO_VERSION "\n"
        "Usage: %s [options] [URL]\n"
        "Options:\n"
        "  -h, --help           Show this help message and exit\n"
        "  -H, --show-header    Show HTTP response header\n"
        "  -r, --raw            Display raw HTML without parsing\n"
        "  -s, --sjis           No UTF-8 -> SJIS conversion\n"
        "  -p, --page           Paging mode\n"
    , name);
    exit(0);
}

int main(int argc, char **argv)
{
    int client_fd;
    struct sockaddr_in server_addr;
    struct hostent *host_entry;
    char hostname[256] = {0};
    char *url = NULL;
    char *path = NULL;
    int port = 0;
    int bytes_sent;
    int show_header = 0;
    int raw_mode = 0;
    int sjis_mode = 0;
    int http_mode = 0;
    int paging_mode = 0;

    path = "/";
    port = 443;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            help(argv[0]);
        } else if (strcmp(argv[i], "-H") == 0 || strcmp(argv[i], "--show-header") == 0) {
            show_header = 1;
        } else if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--raw") == 0) {
            raw_mode = 1;
        } else if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--sjis") == 0) {
            sjis_mode = 1;
        } else if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--page") == 0) {
            paging_mode = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Error: Unknown option %s\n", argv[i]);
            return 1;
        } else if (url == NULL) {
            url = argv[i];

            if (strncmp(url, "http://", 7) == 0) {
                http_mode = 1;
                url += 7;
                port = 80;
            } else if (strncmp(url, "https://", 8) == 0) {
                url += 8;
                port = 443;
            }

            char *slash = strchr(url, '/');
            if (slash) {
                path = slash;
            } else {
                slash = strchr(url, '\0');
            }
            memcpy(hostname, url, slash - url);
            hostname[slash - url] = '\0';
            if (strrchr(hostname, ':')) {
                char *colon = strrchr(hostname, ':');
                *colon = '\0';
                port = atoi(colon + 1);
            }
        } else {
            fprintf(stderr, "Error: Too many arguments\n");
            return 1;
        }
    }

    if (url == NULL) {
        help(argv[0]);
    }

    // ソケットの作成
    client_fd =-1;
    if (!http_mode) {   // httpsの場合、TLS対応ソケットを作成できるか試してみる
        client_fd = socket(AF_INET, SOCK_STREAM_TLS, 0);
        if (client_fd >= 0)
            http_mode = 1;  // TLS処理をソケット側でやってくれるのでhttpと同じ扱いにする
    }
    if (client_fd < 0) {
        client_fd = socket(AF_INET, SOCK_STREAM, 0);
    }
    if (client_fd < 0) {
        if (errno == ENOSYS) {
            fprintf(stderr, "Error: TCP/IP driver is unavailable.\n");
            return 1;
        }
        perror("socket() failed");
        return 1;
    }

    printf("Connecting to %s:%d%s\n", hostname, port, path);
    
    // ホスト名の解決
    host_entry = gethostbyname(hostname);
    if (host_entry == NULL) {
        printf("gethostbyname() failed for %s %d\n", hostname, errno);
        return 1;
    }
    
    printf("Host resolved to: %s\n", inet_ntoa(*(struct in_addr*)host_entry->h_addr_list[0]));
    
    // サーバーアドレスの設定
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    memcpy(&server_addr.sin_addr, host_entry->h_addr_list[0], host_entry->h_length);
    
    // サーバーに接続
    if (connect(client_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect() failed");
        close(client_fd);
        return 1;
    }
    
    printf("Connected to server successfully\n");

    SSL_CTX *ssl_ctx = NULL;
    SSL_EXTENSIONS *ext = NULL;
    SSL *ssl_sock = NULL;

    if (!http_mode) {
#ifdef __human68k__
        struct iocs_time tm1, tm2;
        tm1 = _iocs_ontime();
#endif

        ssl_ctx = ssl_ctx_new(SSL_SERVER_VERIFY_LATER, SSL_DEFAULT_CLNT_SESS);
        ext = ssl_ext_new();
        ssl_sock = ssl_client_new(ssl_ctx, client_fd, NULL, 0, ext);

        int r = ssl_handshake_status(ssl_sock);
        printf("SSL connection %s: ", r == SSL_OK ? "established" : "failed");
#ifdef __human68k__
        tm2 = _iocs_ontime();
        printf("time=%dms ", (tm2.sec - tm1.sec) * 10);
#endif
        printf("status=%d\n\n", r);
        if (r != SSL_OK) {
            ssl_free(ssl_sock);
            ssl_ctx_free(ssl_ctx);
            close(client_fd);
            return 1;
        }
    }

    // HTTP GETリクエストの作成
    snprintf((char *)request, sizeof(request),
             "GET %s HTTP/1.0\r\n"
             "Host: %s\r\n"
             "User-Agent: X68000-HTTPS-Client/1.0\r\n"
             "Accept: */*\r\n"
             "Connection: close\r\n"
             "\r\n",
             path, hostname);
    
    printf("Sending HTTP request:\n");
    printf("--------------------\n");
    printf("%s", request);
    printf("--------------------\n\n");

    // HTTPリクエストを送信
    if (!http_mode) {
        bytes_sent = ssl_write(ssl_sock, request, strlen((char *)request));
    } else {
        bytes_sent = send(client_fd, request, strlen((char *)request), 0);
    }
    if (bytes_sent < 0) {
        printf("ssl_write() failed: %d\n", bytes_sent);
        if (!http_mode) {
            ssl_free(ssl_sock);
            ssl_ctx_free(ssl_ctx);
        }
        close(client_fd);
        return 1;
    }
    
    printf("Sent %d bytes\n", bytes_sent);
    printf("Receiving HTTP response");

    // HTTPレスポンスを受信してバッファに蓄積
    uint8_t *buffer = response;
    size_t buffer_size = 0;
    size_t buffer_remain = sizeof(response) - 1;

    int res;
    while (1) {
        uint8_t recv_buffer[4096];
        uint8_t *ptr;

        if (!http_mode) {
            res = ssl_read(ssl_sock, &ptr);
        } else {
            res = recv(client_fd, recv_buffer, sizeof(recv_buffer) - 1, 0);
            ptr = recv_buffer;
            if (res == 0) {
                res = SSL_CLOSE_NOTIFY;
                break;
            } else if (res > 0) {
                recv_buffer[res] = 0;
            }
        }

        if (res < 0) {
            break;
        }

        if (res > 0) {
            size_t size = buffer_remain < res ? buffer_remain : res;
            memcpy(buffer, ptr, size);
            buffer += size;
            buffer_remain -= size;
            buffer_size += size;
            if (buffer_remain == 0) {
                break;
            }
        }
        putchar('.');
        fflush(stdout);
    }
    printf("\nReceived %lu bytes\n\n", buffer_size);
    *buffer = '\0';

    if (res != SSL_CLOSE_NOTIFY && res != SSL_ERROR_CONN_LOST) {
        printf("ssl_read() failed: %d\n", res);
        if (!http_mode) {
            ssl_free(ssl_sock);
            ssl_ctx_free(ssl_ctx);
        }
        close(client_fd);
        return 1;
    }

    if (!http_mode) {
        ssl_free(ssl_sock);
        ssl_ctx_free(ssl_ctx);
    }
    close(client_fd);

    // HTTPレスポンスからHTMLボディを抽出
    char *html_body = extract_html_body((char *)response);
    if (show_header || raw_mode) {
       printf("HTML Header:\n");
       printf("--------------------\n");
       fwrite(response, 1, html_body - (char *)response, stdout);
       printf("--------------------\n\n");
    }

    uint8_t *sbuffer = NULL;

    // HTMLのパース
    if (!raw_mode) {
        parse_html(html_body, sjis_mode);
    }

    // UTF-8 -> Shift_JIS変換
    if (!sjis_mode) {
        size_t html_body_len = strlen(html_body);
        sbuffer = malloc(html_body_len);
        if (sbuffer == NULL) {
            fprintf(stderr, "Error: Memory allocation failed\n");
            return 1;
        }

        uint8_t *inbuf = (uint8_t *)html_body;
        size_t inbytesleft = html_body_len;
        uint8_t *outbuf = sbuffer;
        size_t outbytesleft = html_body_len;

        do {
            int res = iconv_u2s((char **)&inbuf, &inbytesleft, (char **)&outbuf, &outbytesleft);
            if (res < 0) {
                inbuf++;
                inbytesleft--;
            }
        } while ((char *)inbuf < html_body + html_body_len);
        *outbuf = 0;

        html_body = (char *)sbuffer;
    }

    if (paging_mode) {
        char *p = html_body;
        char *q = p;
        int page_len = 28;
        while (1) {
            int count = 0;
            do {
                q = strchr(q, '\n');
                if (q == NULL) {
                    break;
                }
                q++;
                count++;
            } while (count < page_len);
            if (q == NULL) {
                printf("%s", p);
                break;
            }
            fwrite(p, 1, q - p, stdout);
            p = q;
            printf("-- More --");
            fflush(stdout);
#ifdef __human68k__
            int c = _dos_getc();
#else
            int c = getchar();
#endif
            printf("\r          \r");
            if (c == 'q' || c == 'Q') {
                break;
            } else if (c == ' ') {
                page_len = 1;
            } else {
                page_len = 28;
            }
        }
    } else {
        printf("%s\n", html_body);
    }

    if (sbuffer) {
        free(sbuffer);
    }

    return 0;
}
