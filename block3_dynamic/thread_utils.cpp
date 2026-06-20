#include "../headers/thread_utils.h"

#include <windows.h>
#include <tlhelp32.h>
#include <iostream>

// 
void list_process_threads (HANDLE hThreadSnapshot, DWORD process_id){
    THREADENTRY32 te32;
    te32.dwSize = sizeof(te32);

    if(Thread32First (hThreadSnapshot, &te32)) {
        do{
            if (te32.th32OwnerProcessID == process_id) {
                std::wcout << L"Hilo ID: " << te32.th32ThreadID
                << L" | Prioridad: " << te32.tpBasePri << std::endl;
            }
        } while (Thread32Next(hThreadSnapshot, &te32));
    }
}