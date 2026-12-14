package com.example.shizuku;

interface IShellAuditService {
    String executeCommand(String command, int timeoutMs);
    int getUid();
    void destroy();
}
