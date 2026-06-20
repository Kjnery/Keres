#pragma once

#include <filesystem>
#include <string>

namespace fs = std::filesystem;

// Declaración de la función para listar el contenido de un directorio, definida en src/filesystem_utils.cpp
void list_directory(const fs::path& start_path);
