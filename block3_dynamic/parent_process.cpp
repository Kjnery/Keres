// parent_process.cpp
#include "../headers/parent_process.h"
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <unordered_map>
#include <string>

// Función auxiliar para listar los hilos de un proceso dado
// Recibe el snapshot de hilos y el PID del proceso que queremos analizar
void list_process_threads(HANDLE hThreadSnapshot, DWORD process_id) {
    THREADENTRY32 te32;                  // Estructura que guarda información de cada hilo
    te32.dwSize = sizeof(te32);          // Obligatorio: inicializar con el tamaño de la estructura

    // Thread32First obtiene el primer hilo del snapshot
    if (Thread32First(hThreadSnapshot, &te32)) {
        do {
            // Filtramos: solo mostramos los hilos cuyo OwnerProcessID coincide con el PID del proceso actual
            if (te32.th32OwnerProcessID == process_id) {
                std::wcout << L"   Hilo ID: " << te32.th32ThreadID   // ID único del hilo
                           << L" | Prioridad: " << std::dec << te32.tpBasePri  // Prioridad base del hilo
                           << std::endl;

                           inspect_thread_context(te32.th32ThreadID);
            }
        } while (Thread32Next(hThreadSnapshot, &te32)); // Avanza al siguiente hilo en el snapshot
    }
}

// Función auxiliar para inspeccionar registros de un hilo
void inspect_thread_context(DWORD threadId){
    // Abrimos el hilo con permisos de consulta y suspensión
    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, threadId);

    if(hThread == NULL) {
        std::wcerr << L" No se pudo abrir el hilo ID: " << threadId << std::endl;
        return;
    }
    // Suspendemos el hilo
    SuspendThread(hThread);

    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_FULL; // Pedimos todos los registros

    if (GetThreadContext(hThread, &ctx)) {
        // Imprimimos algunos registros clave
        std::wcout << L"      RIP: 0x" << std::hex << ctx.Rip << std::endl;
        std::wcout << L"      RSP: 0x" << std::hex << ctx.Rsp << std::endl;
        std::wcout << L"      RAX: 0x" << std::hex << ctx.Rax << std::endl;
    } else {
        std::wcerr << L"      Error al obtener contexto del hilo." << std::endl;
    }

    // Reanudamos el hilo
    ResumeThread(hThread);
    CloseHandle(hThread);
}


void list_parent_processes() {
    // Snapshot de procesos: captura todos los procesos activos en el sistema
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        std::wcerr << L"Error al crear snapshot de procesos." << std::endl;
        return;
    }

    // Snapshot de hilos: captura todos los hilos activos en el sistema
    HANDLE hThreadSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hThreadSnapshot == INVALID_HANDLE_VALUE) {
        std::wcerr << L"Error al crear snapshot de hilos." << std::endl;
        CloseHandle(hSnapshot); // Cerramos el snapshot de procesos si falla el de hilos
        return;
    }

    PROCESSENTRY32W pe32;                // Estructura que guarda información de cada proceso
    pe32.dwSize = sizeof(pe32);          // Obligatorio: inicializar con el tamaño de la estructura

    std::unordered_map<DWORD, std::wstring> processMap; // Mapa PID -> Nombre del proceso

    // Primer recorrido: llenar el mapa con todos los procesos
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            processMap[pe32.th32ProcessID] = pe32.szExeFile; // Guardamos PID y nombre
        } while (Process32NextW(hSnapshot, &pe32));
    }

    // Reiniciamos la estructura para el segundo recorrido
    pe32.dwSize = sizeof(pe32);

    // Segundo recorrido: imprimir procesos, resolver padres y listar hilos
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            std::wcout << L"PID: " << pe32.th32ProcessID << std::endl;        // PID del proceso actual
            std::wcout << L"PPID: " << pe32.th32ParentProcessID << std::endl; // PID del proceso padre
            std::wcout << L"Nombre: " << pe32.szExeFile << std::endl;         // Nombre del ejecutable

            // Buscar el nombre del padre en el mapa
            auto it = processMap.find(pe32.th32ParentProcessID);
            if (it != processMap.end()) {
                std::wcout << L"Padre: " << it->second << std::endl;
            } else {
                std::wcout << L"Padre: (no encontrado)" << std::endl;
            }

            // Llamada a la función modular de hilos: muestra todos los hilos del proceso actual
            list_process_threads(hThreadSnapshot, pe32.th32ProcessID);

            std::wcout << L"-----------------------------" << std::endl;
        } while (Process32NextW(hSnapshot, &pe32)); // Avanza al siguiente proceso
    }

    // Cerramos ambos snapshots para liberar recursos del kernel
    CloseHandle(hThreadSnapshot);
    CloseHandle(hSnapshot);
}
