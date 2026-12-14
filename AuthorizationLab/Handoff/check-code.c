/* Lab only: check a held child process. Not a peer authentication API. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 3 || strlen(argv[2]) != 40 ||
        strspn(argv[2], "0123456789abcdef") != 40) return 2;
    char *end = NULL;
    long pid = strtol(argv[1], &end, 10);
    if (!end || *end || pid < 1 || pid > 2147483647L) return 2;
    int value = (int)pid;
    char rule[128];
    snprintf(rule, sizeof(rule), "identifier \"io.clevo0078.lab.fixture\" and cdhash H\"%s\"", argv[2]);
    CFStringRef rule_text = CFStringCreateWithCString(NULL, rule, kCFStringEncodingASCII);
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &value);
    if (!rule_text || !number) return 2;
    const void *keys[] = {kSecGuestAttributePid};
    const void *values[] = {number};
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!attributes) return 2;
    SecCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    OSStatus setup = SecRequirementCreateWithString(rule_text, kSecCSDefaultFlags, &requirement);
    OSStatus lookup = SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code);
    if (setup != errSecSuccess || lookup != errSecSuccess) {
        fprintf(stderr, "CHECK_UNAVAILABLE: requirement=%d lookup=%d\n", (int)setup, (int)lookup);
        return 2;
    }
    OSStatus status = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
    CFRelease(code);
    CFRelease(requirement);
    CFRelease(attributes);
    CFRelease(number);
    CFRelease(rule_text);
    if (status == errSecSuccess) { puts("CODE_MATCH"); return 0; }
    if (status == errSecCSReqFailed) { puts("CODE_REJECTED"); return 1; }
    fprintf(stderr, "CHECK_UNAVAILABLE: validity=%d\n", (int)status);
    return 2;
}
