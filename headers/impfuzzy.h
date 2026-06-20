#pragma once
#include <string>

// Procesa la cadena formateada de importaciones y devuelve su firma difusa única
std::string calculate_impfuzzy(const std::string& import_string);