#include "../headers/filesystem__utils.h"

#include <iostream>
#include <system_error>

void list_directory (const fs::path& start_path) {
    // Maneja errores utilizando std::error_code para evitar excepciones
    std::error_code ec;

    // Itera recursivamente a través del directorio utilizando un iterador recursivo
    for(fs::recursive_directory_iterator it(start_path, ec), end; it != end; it.increment(ec)){
        if(ec){
            std::cerr << "Error Accesing: " << it->path() << " - " << ec.message() << std::endl;
            continue;
        }

        // Imprime la profundidad del archivo/directorio para mostrar la estructura jerárquica
        std::cout << std::string(it.depth() * 2, ' ');

        if(fs::is_directory(it->status())){
            std::cout << "[DIR] " << it->path().filename() << std::endl;
        }
        else if(fs::is_regular_file(it->status())){
            std::cout << "[FILE] " << it->path().filename() << std::endl;
        }
        else {
            std::cout << "[OTHER] " << it->path().filename() << std::endl;
        }
    }
}