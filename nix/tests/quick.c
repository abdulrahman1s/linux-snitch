/* quick-a tcp|udp ADDRESS PORT TIMES [MARK]: sends one small thing and ends, in a process
 * of its own each time. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int once(int type, const char *address, int port, int mark)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
	inet_pton(AF_INET, address, &to.sin_addr);
	int s = socket(AF_INET, type, 0);
	struct timeval limit = { .tv_sec = 5 };
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
	if (mark && setsockopt(s, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)))
		return perror("mark"), 1;
	if (type == SOCK_DGRAM)
		return sendto(s, "hello", 5, 0, (struct sockaddr *)&to, sizeof(to)) != 5;
	if (connect(s, (struct sockaddr *)&to, sizeof(to)))
		return perror("connect"), 1;
	return 0;
}

int main(int count, char **words)
{
	if (count < 5)
		return 2;
	int type = strcmp(words[1], "udp") ? SOCK_STREAM : SOCK_DGRAM, failed = 0;
	int port = atoi(words[3]), times = atoi(words[4]);
	int mark = count > 5 ? strtol(words[5], 0, 0) : 0;
	for (int i = 0; i < times; i++) {
		int status;
		pid_t child = fork();
		if (!child)
			/* A new program, and not only a new process. Browsers and containers
			 * start themselves through this link. */
			execlp(strstr(words[0], "-self") ? "/proc/self/exe" : words[0], words[0], words[1], words[2], words[3], "0",
			      count > 5 ? words[5] : "0", (char *)0);
		waitpid(child, &status, 0);
		failed += status != 0;
	}
	if (!times)
		return once(type, words[2], port, mark);
	if (failed)
		fprintf(stderr, "%d failed\n", failed);
	return failed != 0;
}
