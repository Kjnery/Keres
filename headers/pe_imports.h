#pragma once             // Directiva de preprocesamiento estándar para evitar que este archivo se incluya múltiples veces
#include <windows.h>     // Incluye tipos de datos nativos de Windows necesarios como DWORD o ULONGLONG
#include <vector>        // Incluye el contenedor std::vector para almacenar las estructuras de las secciones
#include <fstream>       // Necesario para pasar referencias a flujos de archivos abiertos (std::ifstream)
#include <string>        // Necesario para el tipo de datos std::string que se retorna en el parseo

// Estructura de datos personalizada para mapear físicamente los bloques de memoria del archivo PE
struct SectionInfo {
    DWORD VirtualAddress;   // Dirección RVA en la que se despliega la sección al ejecutarse en memoria RAM
    DWORD PointerToRawData; // Dirección de offset físico donde se aloja el inicio de la sección en el archivo de disco
    DWORD SizeOfRawData;     // Tamaño total en bytes que ocupa el bloque de datos dentro del archivo físico
};

// Declaración de la función traductora de direcciones virtuales a físicas
DWORD rva_to_offset(DWORD rva, const std::vector<SectionInfo>& sections);

// Declaración de la función analítica encargada de extraer las importaciones y devolver el string estructurado
std::string list_imports(std::ifstream& file, DWORD importRVA, const std::vector<SectionInfo>& sections, bool is64Bit);