/* For Windows: connects to ADDRESS PORT, and stays for a moment. */
#include <winsock2.h>
#include <stdlib.h>

int main(int count, char **words)
{
	WSADATA data;
	struct sockaddr_in to = { .sin_family = AF_INET };
	if (count < 3 || WSAStartup(MAKEWORD(2, 2), &data))
		return 2;
	to.sin_addr.s_addr = inet_addr(words[1]);
	to.sin_port = htons(atoi(words[2]));
	SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
	/* Refused is fine as well: who asked is what counts. */
	connect(s, (struct sockaddr *)&to, sizeof(to));
	Sleep(1000);
	return 0;
}
