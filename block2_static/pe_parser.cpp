#include "../headers/pe_parser.h"     // Cabecera propia del parser PE
#include "../headers/pe_imports.h"    // Cabecera encargada de listar la IAT (funciones importadas)
#include "../headers/impfuzzy.h"       // Cabecera encargada de calcular el hash difuso de comportamiento

#include <iostream>                   // Biblioteca estándar para imprimir datos en la consola (std::cout)
#include <fstream>                    // Biblioteca estándar para manejo y lectura de archivos en disco
#include <cstdint>                    // Tipos de datos con tamaño garantizado (uint16_t, uint32_t, etc.)
#include <windows.h>                  // Estructuras oficiales de Microsoft para el formato Portable Executable
#include <ctime>                      // Funciones para convertir marcas de tiempo de compilación a formato legible
#include <cstring>                    // Utilidades de manipulación de memoria baja como std::memcpy

void parse_pe_file(const std::string& file_path) {
    // Abre el archivo en modo binario estricto (std::ios::binary) para evitar que Windows altere los bytes de salto de línea
    std::ifstream file(file_path, std::ios::binary);
    
    // Si el archivo no existe, está bloqueado o la ruta es incorrecta, aborta la función
    if (!file.is_open()) {
        std::cerr << "Error: no se pudo abrir el archivo " << file_path << std::endl;
        return;
    }

    // === 1. LEER FIRMA MZ ===
    uint16_t mz_signature;
    // Lee los primeros 2 bytes del archivo. Todo ejecutable válido de DOS/Windows debe empezar con estos bytes
    file.read(reinterpret_cast<char*>(&mz_signature), sizeof(mz_signature));
    
    // 0x5A4D corresponde a los caracteres ASCII 'M' y 'Z' (homenaje a Mark Zbikowski, diseñador del formato)
    if (mz_signature != 0x5A4D) {
        std::cout << "El archivo no es un ejecutable PE." << std::endl;
        return;
    }
    std::cout << "Firma MZ encontrada." << std::endl;

    // === 2. LEER E_LFANEW ===
    // Salta directo al offset 0x3C del archivo, donde la cabecera DOS guarda la dirección real de la cabecera PE
    file.seekg(0x003C, std::ios::beg);
    uint32_t e_lfanew;
    // Lee un entero de 4 bytes que contiene el puntero (offset físico en el archivo) hacia la firma PE
    file.read(reinterpret_cast<char*>(&e_lfanew), sizeof(e_lfanew));
    std::cout << "Offset e_lfanew: 0x" << std::hex << e_lfanew << std::endl;

    // === 3. LEER FIRMA PE ===
    // Se posiciona en el offset exacto obtenido de e_lfanew
    file.seekg(e_lfanew, std::ios::beg);
    uint32_t pe_signature;
    // Lee los 4 bytes de la firma PE
    file.read(reinterpret_cast<char*>(&pe_signature), sizeof(pe_signature));
    
    // 0x00004550 equivale a los caracteres ASCII 'P', 'E' seguidos de dos bytes nulos (\0\0)
    if (pe_signature != 0x00004550) {
        std::cout << "No se encontró la firma PE." << std::endl;
        return;
    }
    std::cout << "Firma PE encontrada." << std::endl;

    // === 4. LEER IMAGE_FILE_HEADER (CABECERA COFF) ===
    IMAGE_FILE_HEADER fileHeader;
    // Lee los siguientes 20 bytes fijos que describen las propiedades físicas del archivo binario
    file.read(reinterpret_cast<char*>(&fileHeader), sizeof(IMAGE_FILE_HEADER));

    std::cout << "\n=== INFORMACION DE CABECERA COFF ===" << std::endl;
    // Imprime la arquitectura del procesador para el que fue compilado el archivo
    std::cout << "Arquitectura (Machine): 0x" << std::hex << fileHeader.Machine;
    if (fileHeader.Machine == 0x8664) std::cout << " (x64 / 64-bits)" << std::endl;      // AMD64 / Intel 64
    else if (fileHeader.Machine == 0x014C) std::cout << " (x86 / 32-bits)" << std::endl; // Intel 386 o superior
    else std::cout << " (Desconocida)" << std::endl;

    // Muestra cuántas secciones de datos/código tiene el archivo (por ejemplo: .text, .data, .rsrc)
    std::cout << "Numero de Secciones: " << std::dec << fileHeader.NumberOfSections << std::endl;

    // Convierte el valor TimeDateStamp (segundos transcurridos desde el 1 de enero de 1970) a un tipo legible
    std::time_t raw_time = static_cast<std::time_t>(fileHeader.TimeDateStamp);
    std::tm* time_info = std::localtime(&raw_time); // Convierte los segundos a una estructura de fecha/hora local
    if (time_info != nullptr) {
        char buffer[80];
        // Formatea la estructura de tiempo a una cadena legible día/mes/año hora:minuto:segundo
        std::strftime(buffer, sizeof(buffer), "%d/%m/%Y %H:%M:%S", time_info);
        std::cout << "Fecha de Compilacion: " << buffer << std::endl;
    }

    // === 5. LEER IMAGE_OPTIONAL_HEADER (CABECERA OPCIONAL) ===
    std::cout << "\n=== INFORMACION DE CABECERA OPCIONAL ===" << std::endl;
    DWORD importRVA = 0; // Variable que almacenará la dirección virtual (RVA) de la tabla de importaciones

    // Discriminamos la lectura según la arquitectura, ya que el tamaño de los punteros internos varía
    if (fileHeader.Machine == 0x8664) {
        IMAGE_OPTIONAL_HEADER64 optHeader64;
        // Lee la cabecera opcional estructurada para sistemas de 64 bits
        file.read(reinterpret_cast<char*>(&optHeader64), sizeof(IMAGE_OPTIONAL_HEADER64));
        std::cout << "EntryPoint: 0x" << std::hex << optHeader64.AddressOfEntryPoint << std::endl; // Dirección de la primera instrucción de código ejecutable
        std::cout << "ImageBase: 0x" << std::hex << optHeader64.ImageBase << std::endl;             // Dirección de memoria RAM preferida para cargar el archivo
        // Extrae el RVA del DataDirectory en el índice 1 (IMAGE_DIRECTORY_ENTRY_IMPORT = Importaciones)
        importRVA = optHeader64.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    } else {
        IMAGE_OPTIONAL_HEADER32 optHeader32;
        // Lee la cabecera opcional estructurada para sistemas antiguos o compatibles de 32 bits
        file.read(reinterpret_cast<char*>(&optHeader32), sizeof(IMAGE_OPTIONAL_HEADER32));
        std::cout << "EntryPoint: 0x" << std::hex << optHeader32.AddressOfEntryPoint << std::endl;
        std::cout << "ImageBase: 0x" << std::hex << optHeader32.ImageBase << std::endl;
        importRVA = optHeader32.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    }

    // === 6. LEER TABLA DE SECCIONES ===
    std::cout << "\n=== TABLA DE SECCIONES ===" << std::endl;
    std::vector<SectionInfo> sections; // Vector dinámico para almacenar los mapas de memoria de cada sección
    
    // Itera según el número de secciones que la cabecera COFF indicó previamente
    for (int i = 0; i < fileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sectionHeader;
        // Lee los 40 bytes fijos que definen la cabecera de la sección actual
        file.read(reinterpret_cast<char*>(&sectionHeader), sizeof(IMAGE_SECTION_HEADER));

        // Guarda los datos críticos en nuestra estructura personalizada para las conversiones matemáticas RVA->Offset
        SectionInfo sec {
            sectionHeader.VirtualAddress,   // Dirección virtual relativa en memoria RAM
            sectionHeader.PointerToRawData, // Offset físico de inicio dentro del archivo en el disco
            sectionHeader.SizeOfRawData     // Tamaño real que ocupan los datos en el disco
        };
        sections.push_back(sec); // Inserta la sección en nuestro vector global

        char name[9] = {0}; // Almacén temporal de 9 bytes inicializados en 0 para asegurar el terminador nulo '\0'
        std::memcpy(name, sectionHeader.Name, 8); // Copia los 8 bytes del nombre de la sección (ej: .text)
        std::cout << name << "\tVA: 0x" << std::hex << sectionHeader.VirtualAddress
                  << "\tRAW Size: 0x" << sectionHeader.SizeOfRawData << std::endl;
    }

    // === 7. LEER IMPORT DIRECTORY Y PROCESAR IMPFUZZY ===
    std::cout << "\n=== IMPORTACIONES (DLLs) ===" << std::endl;
    // Si importRVA es diferente de 0, significa que el archivo importa funciones de Windows externas
    if (importRVA != 0) {
        bool is64Bit = (fileHeader.Machine == 0x8664); // Define un flag booleano si la arquitectura es x64
        
        // Invoca a list_imports para extraer la cadena de comportamiento estandarizada
        std::string impfuzzy_buffer = list_imports(file, importRVA, sections, is64Bit);
        
        std::cout << "\n=== MOTOR FORENSE IMPFUZZY ===" << std::endl;
        // Si la cadena no está vacía, procedemos a realizar el cálculo criptográfico difuso
        if (!impfuzzy_buffer.empty()) {
            // Envía la cadena cruda al motor matemático y captura la firma única calculada
            std::string final_hash = calculate_impfuzzy(impfuzzy_buffer);
            std::cout << "[+] Hash Impfuzzy Generado: " << final_hash << std::endl;
        } else {
            std::cout << "[-] No se pudo generar la firma (Sin importaciones validas)." << std::endl;
        }
    } else {
        std::cout << "No se encontraron importaciones." << std::endl;
    }
}