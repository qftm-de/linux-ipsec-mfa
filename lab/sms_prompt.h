// SPDX-License-Identifier: GPL-2.0-or-later
// Private Pipe des laufenden Versuchs. Nie auf das EAP-Passwort zurückfallen.
#include <poll.h>
#include <unistd.h>

static shared_key_t *sms_prompt(void)
{
    struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
    unsigned char line[8] = {0};
    shared_key_t *result = NULL;

    if (write(STDOUT_FILENO, "G", 1) != 1 || poll(&input, 1, 60000) != 1)
    {
        return NULL;
    }
    if (read(input.fd, line, sizeof(line)) == 7 && line[6] == '\n')
    {
        for (size_t i = 0; i < 6; i++)
        {
            if (line[i] < '0' || line[i] > '9')
            {
                goto done;
            }
        }
        result = shared_key_create(SHARED_EAP, chunk_clone(chunk_create(line, 6)));
    }
done:
    memwipe(line, sizeof(line));
    return result;
}
