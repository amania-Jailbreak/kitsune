// SPDX-License-Identifier: MIT OR Apache-2.0
// Original C-locale diagnostics keyed by the Kitsune Darwin errno ABI.
static const char *message(int code) {
    switch (code) {
    case 0: return "No error";
    case 1: return "Operation not permitted";
    case 2: return "File or directory not found";
    case 3: return "No such process";
    case 4: return "Interrupted system call";
    case 5: return "Input/output error";
    case 6: return "Device or address not found";
    case 7: return "Argument list exceeds its limit";
    case 8: return "Unrecognized executable format";
    case 9: return "Invalid file descriptor";
    case 10: return "No child processes";
    case 11: return "Operation would deadlock";
    case 12: return "Cannot allocate memory";
    case 13: return "Permission denied";
    case 14: return "Bad memory address";
    case 15: return "A block device is required";
    case 16: return "Device or resource is busy";
    case 17: return "File already exists";
    case 18: return "Operation crosses filesystem boundaries";
    case 19: return "Device not available";
    case 20: return "Path component is not a directory";
    case 21: return "Expected a file, found a directory";
    case 22: return "Invalid argument";
    case 23: return "System-wide open-file limit reached";
    case 24: return "Process file descriptor limit reached";
    case 25: return "Inappropriate terminal or device control operation";
    case 26: return "Executable is in use";
    case 27: return "File exceeds its size limit";
    case 28: return "Device is out of space";
    case 29: return "Illegal seek";
    case 30: return "Filesystem is read-only";
    case 31: return "File link limit reached";
    case 32: return "Broken pipe";
    case 33: return "Argument outside the function domain";
    case 34: return "Result is outside the representable range";
    case 35: return "Resource temporarily unavailable";
    case 36: return "Operation in progress";
    case 37: return "Operation already in progress";
    case 38: return "Not a socket";
    case 39: return "Destination address is required";
    case 40: return "Message exceeds its size limit";
    case 41: return "Protocol does not match the socket type";
    case 42: return "Protocol option is unavailable";
    case 43: return "Protocol not supported";
    case 44: return "Socket type not supported";
    case 45: return "Feature not supported";
    case 46: return "Protocol family not supported";
    case 47: return "Address family not supported";
    case 48: return "Address already in use";
    case 49: return "Requested address is unavailable";
    case 50: return "Network is down";
    case 51: return "Network is unreachable";
    case 52: return "Connection dropped after a network reset";
    case 53: return "Connection aborted";
    case 54: return "Peer reset the connection";
    case 55: return "No network buffer space";
    case 56: return "Socket is already connected";
    case 57: return "Socket is not connected";
    case 58: return "Socket was shut down";
    case 59: return "Reference count limit reached";
    case 60: return "Operation timed out";
    case 61: return "Connection refused";
    case 62: return "Too many symbolic links while resolving path";
    case 63: return "Name or path exceeds its length limit";
    case 64: return "Host is down";
    case 65: return "No route to the host";
    case 66: return "Directory is not empty";
    case 67: return "Process limit reached";
    case 68: return "User limit reached";
    case 69: return "Disk quota exceeded";
    case 70: return "Stale file handle";
    case 71: return "Object is on a remote filesystem";
    case 72: return "Malformed remote procedure call";
    case 73: return "Remote procedure call version mismatch";
    case 74: return "Remote program is unavailable";
    case 75: return "Remote program version mismatch";
    case 76: return "Remote procedure is unavailable";
    case 77: return "No file locks are available";
    case 78: return "Function not implemented";
    case 79: return "Inappropriate file type or format";
    case 80: return "Authentication failed";
    case 81: return "Authentication is required";
    case 82: return "Device is powered off";
    case 83: return "Device reported an error";
    case 84: return "Value cannot fit in the data type";
    case 85: return "Invalid executable image";
    case 86: return "Executable targets an unsupported CPU";
    case 87: return "Incompatible shared library version";
    case 88: return "Invalid Mach-O image";
    case 89: return "Operation canceled";
    case 90: return "Identifier was removed";
    case 91: return "No message matches the request";
    case 92: return "Invalid byte sequence";
    case 93: return "Extended attribute not found";
    case 94: return "Malformed message";
    case 95: return "Operation requires multiple remote hops";
    case 96: return "No data is available";
    case 97: return "Communication link was severed";
    case 98: return "No STREAMS resources are available";
    case 99: return "Not a STREAMS device";
    case 100: return "Protocol error";
    case 101: return "Timer expired";
    case 102: return "Operation not supported for this object";
    case 103: return "No applicable policy";
    case 104: return "State cannot be recovered";
    case 105: return "Previous owner died";
    case 106: return "Interface output queue is full";
    default: return 0;
    }
}
char *strerror(int code) {
    const char *known = message(code);
    if (known) return (char *)known; // Callers must not modify the result.
    // Only the unknown-code buffer can be overwritten by the next call.
    static char unknown[32];
    static const char prefix[] = "Unknown error ";
    unsigned int i = 0, n = 0, magnitude = (unsigned int)code;
    char digits[sizeof(code) * 3];
    for (; prefix[i]; ++i) unknown[i] = prefix[i];
    if (code < 0) {
        unknown[i++] = '-';
        magnitude = 0u - magnitude;
    }
    do {
        digits[n++] = (char)('0' + magnitude % 10u);
        magnitude /= 10u;
    } while (magnitude);
    while (n) unknown[i++] = digits[--n];
    unknown[i] = 0;
    return unknown;
}
