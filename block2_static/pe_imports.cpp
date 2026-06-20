#include "../headers/pe_imports.h" // Cabecera propia que define las estructuras de sección
#include <iostream>                // Para salida estandar de flujos
#include <fstream>                 // Para leer flujos de archivos binarios
#include <algorithm>               // Proporciona el algoritmo std::transform para manipulación de rangos
#include <cctype>                  // Proporciona std::tolower para convertir caracteres a minúsculas

// ============================================================
//  CONFIGURACION DE LOGGING
// ============================================================
// Cambia esto a false para silenciar los logs de detalle (DEBUG/OK)
// y dejar solo advertencias y errores reales.
static bool VERBOSE_LOGGING = false;

// Pequeños helpers para que los logs sean consistentes y faciles de filtrar (grep "[ERROR]", etc.)
#define LOG_DEBUG(msg) do { if (VERBOSE_LOGGING) std::cout << "[DEBUG] " << msg << std::endl; } while(0)
#define LOG_OK(msg)    do { if (VERBOSE_LOGGING) std::cout << "[OK]    " << msg << std::endl; } while(0)
#define LOG_WARN(msg)  do { std::cerr << "[WARN]  " << msg << std::endl; } while(0)
#define LOG_ERROR(msg) do { std::cerr << "[ERROR] " << msg << std::endl; } while(0)

// Valor sentinela explícito para representar un offset inválido.
// Antes se usaba 0, pero 0 también es un offset físico legítimo, lo que generaba ambigüedad.
constexpr DWORD INVALID_OFFSET = static_cast<DWORD>(-1);

// Algoritmo matemático para traducir una dirección virtual (RAM) a una posición física en el archivo (Disco duro)
DWORD rva_to_offset(DWORD rva, const std::vector<SectionInfo>& sections) {
    // Recorre todas las secciones mapeadas del archivo PE
    for (const auto& sec : sections) {
        // Comprueba si la RVA buscada cae dentro del rango de memoria asignado a esta sección
        if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + sec.SizeOfRawData) {
            // Fórmula: RVA - Inicio Virtual + Inicio Físico en Disco = Posición exacta del byte en el archivo
            DWORD offset = rva - sec.VirtualAddress + sec.PointerToRawData;
            LOG_DEBUG("rva_to_offset: RVA 0x" << std::hex << rva
                      << " -> offset fisico 0x" << offset << std::dec
                      << " (sección VA=0x" << std::hex << sec.VirtualAddress << std::dec << ")");
            return offset;
        }
    }
    // Si no pertenece a ninguna sección válida, retorna un código de error explícito,
    // distinto de cualquier offset físico real (incluyendo el 0).
    LOG_WARN("rva_to_offset: RVA 0x" << std::hex << rva << std::dec
             << " no pertenece a ninguna sección conocida. Se devuelve INVALID_OFFSET.");
    return INVALID_OFFSET;
}

// Pasa todo el nombre de la DLL a minúsculas y remueve la extensión ".dll" para cumplir con la norma Impfuzzy
std::string normalize_dll_name(std::string dllName) {
    // Aplica std::tolower byte por byte sobre toda la cadena de texto
    std::transform(dllName.begin(), dllName.end(), dllName.begin(), [](unsigned char c){ return std::tolower(c); });
    
    // Busca la subcadena ".dll" dentro del nombre
    size_t extPos = dllName.find(".dll");
    if (extPos != std::string::npos) {
        // Corta y extrae únicamente el texto desde el inicio (0) hasta justo antes de la extensión
        dllName = dllName.substr(0, extPos);
    }
    return dllName; // Retorna el nombre limpio (ej: "kernel32.dll" -> "kernel32")
}

// Pasa todo el nombre de la función de la API de Windows a minúsculas puras
std::string normalize_func_name(std::string funcName) {
    // Convierte carácter por carácter a minúsculas usando una expresión lambda
    std::transform(funcName.begin(), funcName.end(), funcName.begin(), [](unsigned char c){ return std::tolower(c); });
    return funcName; // Retorna la función limpia (ej: "GetCommandLineW" -> "getcommandlinew")
}

// Recorre los descriptores de importación del archivo y genera la cadena unificada para el motor Fuzzy
std::string list_imports(std::ifstream& file, DWORD importRVA, const std::vector<SectionInfo>& sections, bool is64Bit) {
    std::string impfuzzy_string = ""; // Cadena acumuladora global que alojará el formato "dll.fun,dll.fun..."

    int totalDlls = 0;
    int totalFuncs = 0;
    int totalErrores = 0;

    LOG_DEBUG("=== Iniciando list_imports === importRVA=0x" << std::hex << importRVA
              << std::dec << " is64Bit=" << (is64Bit ? "true" : "false")
              << " secciones=" << sections.size());

    // Traduce el RVA inicial del directorio de importaciones a una posición física del disco duro
    DWORD importOffset = rva_to_offset(importRVA, sections);
    if (importOffset == INVALID_OFFSET) {
        LOG_ERROR("No se pudo convertir RVA de importaciones (0x" << std::hex << importRVA << std::dec << "). Abortando.");
        return "";
    }
    LOG_OK("RVA de importaciones convertida a offset fisico 0x" << std::hex << importOffset << std::dec);

    DWORD currentDescriptorOffset = importOffset; // Cursor de seguimiento para avanzar entre descriptores de DLLs

    while (true) {
        // Se posiciona en el descriptor actual
        file.seekg(currentDescriptorOffset, std::ios::beg);
        if (file.fail()) {
            // El seekg falló (offset fuera de rango, stream corrupto, etc.)
            LOG_ERROR("seekg invalido en offset 0x" << std::hex << currentDescriptorOffset << std::dec
                      << " (descriptor de importacion). Abortando bucle principal.");
            file.clear();
            ++totalErrores;
            break;
        }

        IMAGE_IMPORT_DESCRIPTOR importDesc;
        // Lee la estructura de 20 bytes que describe la importación de una DLL específica
        file.read(reinterpret_cast<char*>(&importDesc), sizeof(importDesc));
        if (file.fail() || file.eof()) {
            LOG_ERROR("read fallo al leer IMAGE_IMPORT_DESCRIPTOR en offset 0x"
                      << std::hex << currentDescriptorOffset << std::dec
                      << " (posible fin de archivo inesperado). Abortando bucle principal.");
            file.clear();
            ++totalErrores;
            break;
        }
        
        // La tabla de descriptores de importación termina obligatoriamente con una estructura completamente vacía (llena de ceros)
        if (importDesc.Name == 0) {
            LOG_DEBUG("Descriptor de importacion vacio (Name=0) encontrado en offset 0x"
                      << std::hex << currentDescriptorOffset << std::dec << ". Fin de la tabla.");
            break;
        }

        // Avanza el offset base para apuntar al siguiente descriptor en la próxima iteración del bucle
        currentDescriptorOffset += sizeof(IMAGE_IMPORT_DESCRIPTOR);

        // === 1. OBTENER Y NORMALIZAR NOMBRE DE LA DLL ===
        DWORD nameOffset = rva_to_offset(importDesc.Name, sections); // Convierte la RVA del nombre de la DLL a offset de disco
        if (nameOffset == INVALID_OFFSET) {
            // No se pudo ubicar el nombre de esta DLL, saltamos este descriptor por completo
            LOG_WARN("RVA de nombre de DLL invalida (0x" << std::hex << importDesc.Name << std::dec
                     << "). Se omite este descriptor.");
            ++totalErrores;
            continue;
        }

        file.seekg(nameOffset, std::ios::beg);                      // Mueve el lector al offset del nombre
        if (file.fail()) {
            LOG_ERROR("seekg invalido al posicionarse en el nombre de la DLL (offset 0x"
                      << std::hex << nameOffset << std::dec << "). Se omite este descriptor.");
            file.clear();
            ++totalErrores;
            continue;
        }

        char rawDllName[256];
        file.getline(rawDllName, sizeof(rawDllName), '\0');         // Lee caracteres hasta toparse con el terminador nulo '\0'
        if (file.fail()) {
            // getline no encontro el delimitador antes de EOF o del limite del buffer
            LOG_ERROR("getline fallo leyendo nombre de DLL en offset 0x" << std::hex << nameOffset << std::dec
                      << ". Se omite este descriptor.");
            file.clear();
            ++totalErrores;
            continue;
        }
        
        std::string dllNameClean = normalize_dll_name(rawDllName);  // Normaliza el texto extraído (minúsculas y sin .dll)
        LOG_OK("DLL leida correctamente: \"" << rawDllName << "\" -> normalizada: \"" << dllNameClean << "\"");
        std::cout << "\n[+] DLL Importada: " << rawDllName << std::endl; // Imprime el nombre original estético en pantalla
        ++totalDlls;

        // === 2. RECORRER LISTA DE FUNCIONES (THUNKS) ===
        // Usamos OriginalFirstThunk (Import Name Table) si está disponible; si es 0, caemos a FirstThunk por compatibilidad
        DWORD thunkRVA = (importDesc.OriginalFirstThunk != 0) ? importDesc.OriginalFirstThunk : importDesc.FirstThunk;
        DWORD thunkOffset = rva_to_offset(thunkRVA, sections); // Convierte la RVA de la tabla de funciones a offset físico

        if (thunkOffset == INVALID_OFFSET) {
            LOG_WARN("No se pudo convertir thunkRVA (0x" << std::hex << thunkRVA << std::dec
                     << ") para la DLL \"" << dllNameClean << "\". Esta DLL quedara sin funciones listadas.");
            ++totalErrores;
        } else {
            DWORD currentThunkOffset = thunkOffset; // Cursor interno para avanzar sobre las funciones de esta DLL específica
            while (true) {
                file.seekg(currentThunkOffset, std::ios::beg); // Posiciona el lector en el thunk correspondiente
                if (file.fail()) {
                    LOG_ERROR("seekg invalido en thunk (offset 0x" << std::hex << currentThunkOffset << std::dec
                              << ") para la DLL \"" << dllNameClean << "\". Abortando funciones de esta DLL.");
                    file.clear();
                    ++totalErrores;
                    break;
                }
                
                DWORD thunkData32 = 0;
                ULONGLONG thunkData64 = 0;
                bool isOrdinal = false;   // Flag para saber si la función se importa por número (Ordinal) en vez de por nombre
                DWORD funcNameRVA = 0;    // Almacenará la RVA que apunta a la estructura del nombre de la función

                // Separación analítica según los bits del ejecutable
                if (is64Bit) {
                    // En 64 bits los punteros de la lista miden 8 bytes (ULONGLONG)
                    file.read(reinterpret_cast<char*>(&thunkData64), sizeof(thunkData64));
                    if (file.fail() || file.eof()) {
                        LOG_ERROR("read fallo leyendo thunk de 64 bits en offset 0x"
                                  << std::hex << currentThunkOffset << std::dec
                                  << " para \"" << dllNameClean << "\". Abortando funciones de esta DLL.");
                        file.clear();
                        ++totalErrores;
                        break;
                    }
                    if (thunkData64 == 0) {
                        LOG_DEBUG("Thunk en 0 (fin de funciones) para DLL \"" << dllNameClean << "\".");
                        break; // Un valor 0 marca el fin de funciones importadas de esta DLL
                    }
                    currentThunkOffset += sizeof(ULONGLONG); // Desplaza el cursor 8 bytes hacia adelante
                    
                    // Verifica si el bit más significativo (bit 63) está encendido; si es así, es una importación por Ordinal
                    isOrdinal = (thunkData64 & 0x8000000000000000ULL);
                    funcNameRVA = static_cast<DWORD>(thunkData64); // El resto del valor contiene el RVA al nombre
                } else {
                    // En 32 bits los punteros de la lista miden 4 bytes (DWORD)
                    file.read(reinterpret_cast<char*>(&thunkData32), sizeof(thunkData32));
                    if (file.fail() || file.eof()) {
                        LOG_ERROR("read fallo leyendo thunk de 32 bits en offset 0x"
                                  << std::hex << currentThunkOffset << std::dec
                                  << " para \"" << dllNameClean << "\". Abortando funciones de esta DLL.");
                        file.clear();
                        ++totalErrores;
                        break;
                    }
                    if (thunkData32 == 0) {
                        LOG_DEBUG("Thunk en 0 (fin de funciones) para DLL \"" << dllNameClean << "\".");
                        break; // Un valor 0 marca el fin de funciones
                    }
                    currentThunkOffset += sizeof(DWORD); // Desplaza el cursor 4 bytes hacia adelante
                    
                    // Verifica si el bit más significativo (bit 31) está encendido
                    isOrdinal = (thunkData32 & 0x80000000);
                    funcNameRVA = thunkData32;
                }

                if (isOrdinal) {
                    LOG_DEBUG("Funcion importada por ORDINAL (RVA cruda 0x" << std::hex << funcNameRVA << std::dec
                              << ") en DLL \"" << dllNameClean << "\". Se omite (impfuzzy solo usa nombres).");
                    continue;
                }

                // El puntero funcNameRVA apunta a una estructura IMAGE_IMPORT_BY_NAME.
                DWORD rawFuncNameOffset = rva_to_offset(funcNameRVA, sections);
                if (rawFuncNameOffset == INVALID_OFFSET) {
                    // RVA de funcion invalida: no seguimos leyendo, pasamos al siguiente thunk
                    LOG_WARN("RVA de funcion invalida (0x" << std::hex << funcNameRVA << std::dec
                             << ") en DLL \"" << dllNameClean << "\". Se omite esta funcion.");
                    ++totalErrores;
                    continue;
                }

                // Sumamos +2 bytes para saltar el campo "Hint" (un índice numérico interno de optimización) y llegar directo al texto.
                DWORD funcNameOffset = rawFuncNameOffset + 2;
                file.seekg(funcNameOffset, std::ios::beg);
                if (file.fail()) {
                    LOG_ERROR("seekg invalido al posicionarse en nombre de funcion (offset 0x"
                              << std::hex << funcNameOffset << std::dec << "). Se omite esta funcion.");
                    file.clear();
                    ++totalErrores;
                    continue;
                }

                char rawFuncName[256];
                file.getline(rawFuncName, sizeof(rawFuncName), '\0'); // Extrae la cadena de texto de la función de Windows
                if (file.fail()) {
                    // No se pudo leer un nombre limpio, no contaminamos la cadena con basura
                    LOG_ERROR("getline fallo leyendo nombre de funcion en offset 0x"
                              << std::hex << funcNameOffset << std::dec << ". Se omite esta funcion.");
                    file.clear();
                    ++totalErrores;
                    continue;
                }

                if (rawFuncName[0] != '\0') { // Si la función tiene un nombre válido y no nulo
                    LOG_OK("Funcion leida correctamente: \"" << rawFuncName << "\" en DLL \"" << dllNameClean << "\"");
                    std::cout << "    -> " << rawFuncName << std::endl; // Imprime la función estética original en pantalla
                    
                    std::string funcNameClean = normalize_func_name(rawFuncName); // Convierte la función a minúsculas
                    
                    // Si ya hay datos previos en la cadena global, añade una coma como separador estricto
                    if (!impfuzzy_string.empty()) {
                        impfuzzy_string += ",";
                    }
                    // Concatena al bloque global con la estructura oficial: "dll_limpia.funcion_limpia"
                    impfuzzy_string += dllNameClean + "." + funcNameClean;
                    ++totalFuncs;
                } else {
                    LOG_WARN("Nombre de funcion vacio en offset 0x" << std::hex << funcNameOffset << std::dec
                             << " (DLL \"" << dllNameClean << "\"). Se omite.");
                }
            }
        }
    }

    LOG_DEBUG("=== Fin de list_imports === DLLs procesadas=" << totalDlls
              << " funciones extraidas=" << totalFuncs
              << " errores/advertencias=" << totalErrores
              << " longitud cadena final=" << impfuzzy_string.size());

    if (totalErrores > 0) {
        LOG_WARN("Se registraron " << totalErrores << " errores/advertencias durante el parseo. "
                 "Revisa los logs [WARN]/[ERROR] arriba para ver si afectaron el resultado final.");
    }

    return impfuzzy_string; // Retorna la macro-cadena unificada de comportamiento lista para procesar
}