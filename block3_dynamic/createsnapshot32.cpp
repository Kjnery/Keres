#include "../headers/createsnapshot32.h"

#include <windows.h>
#include <tlhelp32.h>

// Función para listar los procesos en ejecución que coinciden con un nombre de proceso dado
void list_processes() {
    // Crea un snapshot de los procesos en el sistema
HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); // Crea un snapshot de todos los procesos en ejecución

// Verifica si el snapshot se creó correctamente
PROCESSENTRY32W pe32;
pe32.dwSize = sizeof(pe32); // Inicializa la estructura PROCESSENTRY32W

// Itera a través de los procesos en el snapshot
if (Process32FirstW(hSnapshot, &pe32)) {
    do {
        
    } while (Process32NextW(hSnapshot, &pe32)); // Continúa iterando hasta que no haya más procesos
}

CloseHandle(hSnapshot);
}