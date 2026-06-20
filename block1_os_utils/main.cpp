#include "../headers/filesystem__utils.h"
#include "../headers/parent_process.h"
#include "../headers/createsnapshot32.h"
#include "../headers/pe_parser.h" // NUEVO

#include <filesystem>
#include <windows.h>
#include <iostream>

namespace fs = std::filesystem;

int main(int argc, char* argv[]){
    // Si se proporciona un argumento, lo evaluamos; si no, usamos el directorio actual
    fs::path target_path = argc > 1 ? argv[1] : fs::current_path();

    if (fs::is_regular_file(target_path)) {
        // SI ES UN ARCHIVO (sea .txt, .exe, .jpg o lo que sea): ejecutamos el parser agnóstico
        std::cout << "Analizando archivo de forma estatica: " << target_path.string() << std::endl;
        parse_pe_file(target_path.string());
    } 
    else if (fs::is_directory(target_path)) {
        // SI ES UN DIRECTORIO: ejecutamos tus herramientas del Bloque 1
        list_directory(target_path);
        list_parent_processes();
    } 
    else {
        std::cerr << "Ruta no valida." << std::endl;
    }

    return 0;
}