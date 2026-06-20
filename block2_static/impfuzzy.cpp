#include "../headers/impfuzzy.h" // Cabecera que contiene la definición de la interfaz de hashing
#include <vector>                // Biblioteca estándar para manejo de estructuras lineales si se requiere
#include <sstream>               // Flujos de cadenas (std::stringstream) para formatear texto y construir strings fácilmente
#include <iomanip>               // Manipuladores de flujo para dar formato de salida numérico o textual específico

// Constantes matemáticas oficiales del algoritmo Hash no criptográfico de alto rendimiento FNV-1a (32 bits)
const unsigned int FNV_PRIME = 0x01000193;   // Número primo FNV de 32 bits utilizado para la dispersión binaria por multiplicación
const unsigned int FNV_OFFSET = 0x811C9DC5;  // Valor base de inicialización (offset de compensación) para hashes FNV de 32 bits

// Algoritmo matemático FNV-1a encargado de convertir cualquier texto parcial en un identificador numérico altamente distribuido
unsigned int fnv1a_hash(const std::string& str) {
    unsigned int hash = FNV_OFFSET; // Inicializa el acumulador numérico con el valor offset de compensación estándar
    for (char c : str) {
        hash ^= static_cast<unsigned char>(c); // Operación XOR (O exclusivo) bit a bit entre el carácter actual y el hash acumulado
        hash *= FNV_PRIME;                     // Multiplica el acumulador por el número primo para mezclar y dispersar los bits drásticamente
    }
    return hash; // Retorna el número resultante de 32 bits único para ese bloque de texto
}

// Implementación del motor de agrupamiento difuso (Piecewise Hashing) estilo SSDEEP para generar la firma de comportamiento
std::string calculate_impfuzzy(const std::string& import_string) {
    // Si la cadena de importaciones está vacía, retorna la firma nula por defecto bajo el estándar
    if (import_string.empty()) return "0:0:0";

    // === 1. CÁLCULO DEL TAMAÑO DE BLOQUE DINÁMICO ===
    size_t length = import_string.length(); // Obtiene la longitud total en caracteres de la cadena de importaciones
    unsigned int blocksize = 3;             // Inicializa el tamaño base mínimo de bloque en 3 bytes
    
    // Bucle para ajustar dinámicamente el factor de escala (blocksize) asegurando que la firma resultante 
    // no se extienda indefinidamente y mantenga una escala proporcional al volumen del texto analizado
    while (blocksize * 64 < length) {
        blocksize *= 2; // Duplica iterativamente el tamaño del bloque para compactar la firma de archivos gigantes
    }

    std::stringstream hash1, hash2; // Flujos de almacenamiento para ir construyendo las dos firmas paralelas
    std::string current_chunk = ""; // Buffer temporal para acumular caracteres de la ventana deslizante actual
    
    // Tabla oficial de traducción de caracteres estilo Base64. Convierte números de 0 a 63 en caracteres de texto seguro e imprimible
    const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    // === 2. VENTANA DESLIZANTE / PIECEWISE PROCESSING ===
    for (size_t i = 0; i < length; ++i) {
        current_chunk += import_string[i]; // Añade el carácter actual al bloque de evaluación

        // Se dispara una pieza de la firma difusa cuando el fragmento acumulado alcanza el tamaño del bloque determinado
        // o cuando se detecta el delimitador estricto de una función (la coma ',') para capturar unidades lógicas
        if (current_chunk.length() >= blocksize || import_string[i] == ',') {
            unsigned int h = fnv1a_hash(current_chunk); // Calcula el hash FNV-1a numérico de este fragmento de texto
            hash1 << b64_chars[h % 64];                  // Reduce el hash a escala 64 usando el módulo (%) y mapea su carácter Base64 en la firma 1
            
            // Lógica de firma secundaria paralela procesada al doble de tamaño de bloque (blocksize * 2)
            // Esto permite correlacionar similitudes si los archivos sufren desplazamientos de bytes masivos
            if (i % (blocksize * 2) == 0) {
                hash2 << b64_chars[(h >> 2) % 64]; // Desplaza bits y mapea el carácter Base64 correspondiente en la firma 2
            }
            current_chunk = ""; // Limpia por completo el fragmento acumulado para iniciar la recolección de la siguiente pieza
        }
    }

    // Almacena las firmas en strings estándar de C++
    std::string s1 = hash1.str();
    std::string s2 = hash2.str();
    
    // Asegura que las firmas tengan un contenido mínimo estándar ("A" equivale a valor vacío en base64) si la cadena fue muy corta
    if (s1.empty()) s1 = "A";
    if (s2.empty()) s2 = "A";

    // Delimita y recorta visualmente la longitud de la firma para mantener el estándar legible en base de datos forense
    if (s1.length() > 32) s1 = s1.substr(0, 32);
    if (s2.length() > 16) s2 = s2.substr(0, 16);

    // === 3. CONSTRUCCIÓN DEL FORMATO FINAL ===
    std::stringstream final_signature;
    // Empaqueta la firma siguiendo la sintaxis internacional estricta: blocksize:hash_primario:hash_secundario
    final_signature << blocksize << ":" << s1 << ":" << s2;
    return final_signature.str(); // Retorna la cadena completa terminada (ej: "96:dyiHgF...:A")
}