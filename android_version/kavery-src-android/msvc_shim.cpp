// msvc_shim.cpp — шим MSVC CRT для статической линковки WebView2LoaderStatic.lib
// (библиотека собрана MSVC) под llvm-mingw/gnullvm. Даёт символы, которых нет
// в mingw CRT: security cookie (/GS), magic statics и nothrow new/delete.
//
// БЕЗ С++-ЗАГОЛОВКОВ: тройлет x86_64-pc-windows-msvc не имеет C++-библиотеки
// (заголовки libc++ в llvm-mingw собраны под mingw-тройлет). Всё — builtins
// clang и вручную объявленные CRT-функции. Имена operator new/delete заданы
// через __asm__-метки в MSVC-манглинге — они и ищет линкер в .lib.
//
// Компилируется clang++ с тройлетом x86_64-pc-windows-msvc (см. build.rs),
// линкуется в exe через cargo:rustc-link-arg.

typedef __SIZE_TYPE__ usize;

extern "C" {

// ── ucrt/kernel32 (идут с llvm-mingw CRT) ─────────────────────────────────
void* malloc(usize);
void free(void*);
void Sleep(unsigned long ms);

// ── security cookie (/GS) ─────────────────────────────────────────────────
unsigned long long __security_cookie = 0x00002B992DDFA232ull;

void __security_check_cookie(unsigned long long) {
    // стек шима не под GS-охраной: проверка — no-op, символ нужен линкеру
}

void __report_gsfailure(unsigned long long) {
    __builtin_trap();
}

// ── magic statics (_Init_thread_*) ────────────────────────────────────────
// Контракт MSVC: _Init_thread_header возвращает -1, если ПРАВО инициализации
// у нас (после чего код вызывает _Init_thread_footer), либо ≠-1 —
// инициализация уже завершена другим потоком (ждём до готовности).
// Атомарные константы clang: ACQUIRE=2, ACQ_REL=4, SEQ_CST=5.
__declspec(thread) int _Init_thread_epoch = 0;

int _Init_thread_header(int* pOnce, int* pNumWaiters, int* pOnceComplete) {
    (void)pNumWaiters;
    for (;;) {
        if (__atomic_load_n(pOnceComplete, 2)) {
            return 0; // готово — не инициализировать
        }
        int expected = 0;
        if (__atomic_compare_exchange_n(pOnce, &expected, 1, false, 4, 2)) {
            return -1; // инициализируем мы
        }
        Sleep(0);
    }
}

void _Init_thread_footer(int* pOnceComplete) {
    __atomic_store_n(pOnceComplete, 1, 5);
}

void _Init_thread_abort(int* pOnce) {
    __atomic_store_n(pOnce, 0, 5);
}

// ── nothrow new/delete (имена из llvm-nm WebView2LoaderStatic.lib) ─────────
// ??2@  — operator new(size_t, nothrow_t const&)
// ??3@  — operator delete(void*, size_t)          [sized]
// ??_U@ — operator new[](size_t)                  [throwing]
// ??_V@ — operator delete[](void*)
void* msvc_op_new_nt(usize sz, void* tag) __asm__("??2@YAPEAX_KAEBUnothrow_t@std@@@Z");
void msvc_op_del_sized(void* p, usize sz) __asm__("??3@YAXPEAX_K@Z");
void* msvc_op_new_arr(usize sz) __asm__("??_U@YAPEAX_K@Z");
void msvc_op_del_arr(void* p) __asm__("??_V@YAXPEAX@Z");

void* msvc_op_new_nt(usize sz, void*) { return malloc(sz ? sz : 1); }
void msvc_op_del_sized(void* p, usize) { if (p) free(p); }
void* msvc_op_new_arr(usize sz) {
    void* p = malloc(sz ? sz : 1);
    if (!p) __builtin_trap(); // throwing-вариант: нет C++-рунтайма — падаем
    return p;
}
void msvc_op_del_arr(void* p) { if (p) free(p); }

// ── std::nothrow — сам объект-метка ───────────────────────────────────────
// loader_impl.cc передаёт &std::nothrow в operator new: нужен не только тип,
// но и сам глобальный объект (@1@ = ссылка на первый namespace имени).
struct nothrow_t { unsigned char _[1]; };
extern const nothrow_t nothrow_obj __asm__("?nothrow@std@@3Unothrow_t@1@B");
const nothrow_t nothrow_obj = {{0}};

} // extern "C"
