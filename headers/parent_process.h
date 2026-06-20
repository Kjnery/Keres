#pragma once

#include <windows.h>

void list_parent_processes();
void list_process_threads(HANDLE hThreadSnapshot, DWORD process_id);
void inspect_thread_context(DWORD threadId);