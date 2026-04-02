#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

void simulate_activity() {
    printf("🚀 Mach-O Native Simulation Started\n");
    printf("==================================================\n");

    // 1. Network Activity (DNS Lookup)
    printf("\n[1] Performing DNS lookup for google.com...\n");
    struct hostent *he = gethostbyname("google.com");
    if (he) {
        printf("✅ DNS Success: %s\n", inet_ntoa(*(struct in_addr *)he->h_addr));
    }

    // 2. File Activity (Config Modification)
    printf("\n[2] Modifying config file...\n");
    FILE *f = fopen("/tmp/macho_config_test.ini", "w");
    if (f) {
        fprintf(f, "[Settings]\nmacho_test=true\ntimestamp=123456789\n");
        fclose(f);
        printf("✅ Created /tmp/macho_config_test.ini\n");
    }

    // 3. Persistence Activity (LaunchAgent Simulation)
    printf("\n[3] Simulating persistence attempt...\n");
    char path[512];
    snprintf(path, sizeof(path), "%s/Library/LaunchAgents/com.macho.test.plist", getenv("HOME"));
    f = fopen(path, "w");
    if (f) {
        fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist>Mach-O Simulation</plist>");
        fclose(f);
        printf("⚠️  Created simulated LaunchAgent: %s\n", path);
    }

    printf("\n✅ Simulation Complete. Native behavior triggered.\n");
    sleep(1);
}

int main() {
    simulate_activity();
    return 0;
}
