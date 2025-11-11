#include <bits/stdc++.h>
using namespace std;
using steady_clock = chrono::steady_clock;

inline int letterVal(char c) { return toupper(c) - 'A'; }
inline char valLetter(int v) { return char('A' + (v % 26 + 26) % 26); }

string normalize(const string &s) {
    string out; out.reserve(s.size());
    for (char ch : s) if (isalpha((unsigned char)ch)) out.push_back(toupper((unsigned char)ch));
    return out;
}

static std::mt19937_64 rng((uint64_t)chrono::high_resolution_clock::now().time_since_epoch().count());
int randInt(int a, int b) { std::uniform_int_distribution<int> d(a,b); return d(rng); }

// -------------------- Cipher functions --------------------
// compute Caesar shift from 10-letter key
int compute_shift_from_key(const string &key10) {
    int sum = 0;
    for (char c : key10) sum += letterVal(c);
    return sum % 26;
}

// Vigenere encrypt (key length 10 assumed)
string vigenere_encrypt(const string &plain, const string &key10) {
    string p = normalize(plain);
    string out(p.size(), 'A');
    for (size_t i = 0; i < p.size(); ++i) {
        int pv = letterVal(p[i]);
        int kv = letterVal(key10[i % 10]);
        out[i] = valLetter((pv + kv) % 26);
    }
    return out;
}

string vigenere_decrypt(const string &vtext, const string &key10) {
    string out(vtext.size(), 'A');
    for (size_t i = 0; i < vtext.size(); ++i) {
        int vv = letterVal(vtext[i]);
        int kv = letterVal(key10[i % 10]);
        out[i] = valLetter((vv - kv + 26) % 26);
    }
    return out;
}

string caesar_shift(const string &text, int shift) {
    string out(text.size(), 'A');
    for (size_t i = 0; i < text.size(); ++i) out[i] = valLetter((letterVal(text[i]) + shift) % 26);
    return out;
}
string caesar_unshift(const string &text, int shift) {
    return caesar_shift(text, (26 - (shift % 26)) % 26);
}

// combined encrypt/decrypt
string encrypt_combined(const string &plaintext, const string &key10) {
    string v = vigenere_encrypt(plaintext, key10);
    int shift = compute_shift_from_key(key10);
    return caesar_shift(v, shift);
}
string decrypt_combined(const string &ciphertext, const string &key10) {
    int shift = compute_shift_from_key(key10);
    string v = caesar_unshift(ciphertext, shift);
    return vigenere_decrypt(v, key10);
}

// -------------------- English frequency & scoring --------------------
const double englishFreq[26] = {
    8.167,1.492,2.782,4.253,12.702,2.228,2.015,6.094,6.966,0.153,
    0.772,4.025,2.406,6.749,7.507,1.929,0.095,5.987,6.327,9.056,
    2.758,0.978,2.360,0.150,1.974,0.074
};

double chi_squared_from_counts(const array<int,26> &counts, int total) {
    if (total <= 0) return 1e9;
    double chi2 = 0.0;
    for (int i = 0; i < 26; ++i) {
        double obs = counts[i];
        double exp = englishFreq[i] * total / 100.0;
        double diff = obs - exp;
        chi2 += (diff * diff) / (exp + 1e-9);
    }
    return chi2;
}

// -------------------- Attacks --------------------

struct FreqAttackResult {
    string recovered_key;
    string plaintext;
    double score;
    int tested_shift;
};

FreqAttackResult attack_frequency_only(const string &ciphertext) {
    int N = (int)ciphertext.size();
    FreqAttackResult bestRes;
    bestRes.score = 1e18;
    bestRes.tested_shift = -1;
    
    for (int s = 0; s < 26; ++s) {
        string v_candidate = caesar_unshift(ciphertext, s);
        string cand_key(10, 'A');
        
        for (int pos = 0; pos < 10; ++pos) {
            array<int,26> counts; counts.fill(0);
            int total = 0;
            for (int i = pos; i < N; i += 10) {
                counts[ letterVal(v_candidate[i]) ]++;
                ++total;
            }
            if (total == 0) { cand_key[pos] = 'A'; continue; }
            double bestChi = 1e18;
            int bestK = 0;
            for (int k = 0; k < 26; ++k) {
                
                array<int,26> shifted; shifted.fill(0);
                for (int a=0;a<26;++a) shifted[(a - k + 26) % 26] = counts[a];
                double chi = chi_squared_from_counts(shifted, total);
                if (chi < bestChi) { bestChi = chi; bestK = k; }
            }
            cand_key[pos] = valLetter(bestK);
        }
        
        string plain_candidate = decrypt_combined(ciphertext, cand_key);
        array<int,26> countsFull; countsFull.fill(0);
        for (char c : plain_candidate) countsFull[ letterVal(c) ]++;
        double score = chi_squared_from_counts(countsFull, (int)plain_candidate.size());
        if (score < bestRes.score) {
            bestRes.score = score;
            bestRes.recovered_key = cand_key;
            bestRes.plaintext = plain_candidate;
            bestRes.tested_shift = s;
        }
    }
    return bestRes;
}


struct KnownPlainResult {
    string recovered_key;
    string plaintext;
    double score;
    int tested_shift;
};

KnownPlainResult attack_known_plaintext(const string &known_prefix, const string &ciphertext) {
    string known = normalize(known_prefix);
    int N = (int)ciphertext.size();
    int L = (int)known.size();
    KnownPlainResult bestRes;
    bestRes.score = 1e18;
    bestRes.tested_shift = -1;
    if (L == 0) return bestRes;
    
    for (int s = 0; s < 26; ++s) {
        string v_candidate = caesar_unshift(ciphertext, s);
        vector<int> keyNums(10, -1);
        for (int i = 0; i < min(L, N); ++i) {
            int kidx = i % 10;
            int v = letterVal(v_candidate[i]);
            int p = letterVal(known[i]);
            int k = (v - p + 26) % 26;
            if (keyNums[kidx] == -1) keyNums[kidx] = k;
            else {
                
            }
        }
        
        string cand_key(10, 'A');
        for (int j = 0; j < 10; ++j) cand_key[j] = valLetter( keyNums[j] == -1 ? 0 : keyNums[j] );
        string plain_candidate = decrypt_combined(ciphertext, cand_key);
        array<int,26> countsFull; countsFull.fill(0);
        for (char c : plain_candidate) countsFull[ letterVal(c) ]++;
        double score = chi_squared_from_counts(countsFull, (int)plain_candidate.size());
        if (score < bestRes.score) {
            bestRes.score = score;
            bestRes.recovered_key = cand_key;
            bestRes.plaintext = plain_candidate;
            bestRes.tested_shift = s;
        }
    }
    return bestRes;
}

struct CompareResult {
    double letter_accuracy; 
    bool exact;
    bool key_match;
};

CompareResult compare_plaintexts(const string &true_plain, const string &recovered_plain, const string &true_key, const string &recovered_key) {
    int n = (int)true_plain.size();
    if (n == 0) return { -1.0, false, (true_key == recovered_key) };
    int matches = 0;
    for (int i = 0; i < n; ++i) if (true_plain[i] == recovered_plain[i]) ++matches;
    return { double(matches) / double(n), matches == n, (true_key == recovered_key) };
}

// -------------------- Simulation --------------------
int main(int argc, char** argv) {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    int trials_per_len = 50;
    string out_csv = "cipher_sim_results.csv";
    if (argc >= 2) trials_per_len = stoi(argv[1]);
    if (argc >= 3) out_csv = argv[2];

    string sample = "It was the best of times it was the worst of times. "
                    "The quick brown fox jumps over the lazy dog and other common phrases in english text. "
                    "This sample uses a variety of words to approximate english distribution. "
                    "Many letters repeat with predictable frequency in long English text.";
    string pool = normalize(sample);
    
    while ((int)pool.size() < 20000) pool += normalize(sample);

    vector<int> lengths = {50, 100, 200, 500, 1000};
    vector<int> known_prefix_lengths = {0, 5, 10, 20, 50};

    
    ofstream csv(out_csv);
    if (!csv.is_open()) {
        cerr << "Failed to open " << out_csv << " for writing.\n";
        return 1;
    }
    csv << "length,trial,key,freq_recovered_key,freq_letter_acc,freq_exact,freq_key_match,freq_time,known_prefix_len,kp_recovered_key,kp_letter_acc,kp_exact,kp_key_match,kp_time\n";

    cout << "Simulation: trials_per_length=" << trials_per_len << "\n";
    cout << "Output CSV: " << out_csv << "\n";
    cout << "Running trials for lengths:";
    for (int L : lengths) cout << " " << L;
    cout << "\n";

    auto start_all = steady_clock::now();
    for (int len : lengths) {
        for (int trial = 0; trial < trials_per_len; ++trial) {
            int pos = randInt(0, max(0, (int)pool.size() - len - 1));
            string plaintext = pool.substr(pos, len);
            
            string key10(10,'A');
            for (int i = 0; i < 10; ++i) key10[i] = valLetter(randInt(0,25));
            string ciphertext = encrypt_combined(plaintext, key10);

            auto t0 = steady_clock::now();
            FreqAttackResult freqRes = attack_frequency_only(ciphertext);
            auto t1 = steady_clock::now();
            double freq_time = chrono::duration<double>(t1 - t0).count();
            CompareResult cmpFreq = compare_plaintexts(plaintext, freqRes.plaintext, key10, freqRes.recovered_key);

            for (int kp_len : known_prefix_lengths) {
                KnownPlainResult kpRes;
                double kp_time = 0.0;
                CompareResult cmpKP = {-1.0,false,false};
                if (kp_len == 0) {
                    
                    kpRes.recovered_key = "";
                    kpRes.plaintext = "";
                } else {
                    string known_prefix = plaintext.substr(0, min(kp_len, len));
                    auto s0 = steady_clock::now();
                    kpRes = attack_known_plaintext(known_prefix, ciphertext);
                    auto s1 = steady_clock::now();
                    kp_time = chrono::duration<double>(s1 - s0).count();
                    cmpKP = compare_plaintexts(plaintext, kpRes.plaintext, key10, kpRes.recovered_key);
                }
                
                csv << len << "," << trial << ",";
                csv << key10 << ",";
                csv << freqRes.recovered_key << ",";
                if (cmpFreq.letter_accuracy < 0) csv << ",";
                else csv << fixed << setprecision(6) << cmpFreq.letter_accuracy << ",";
                csv << (cmpFreq.exact ? 1 : 0) << ",";
                csv << (cmpFreq.key_match ? 1 : 0) << ",";
                csv << fixed << setprecision(6) << freq_time << ",";
                csv << kp_len << ",";
                csv << (kp_len==0 ? "" : kpRes.recovered_key) << ",";
                if (kp_len==0) csv << ",";
                else csv << fixed << setprecision(6) << (cmpKP.letter_accuracy<0?0:cmpKP.letter_accuracy) << ",";
                if (kp_len==0) csv << ",";
                else csv << (cmpKP.exact ? 1 : 0) << ",";
                if (kp_len==0) csv << ",";
                else csv << (cmpKP.key_match ? 1 : 0) << ",";
                if (kp_len==0) csv << "\n";
                else csv << fixed << setprecision(6) << kp_time << "\n";
            }
        }
        cout << "Completed length " << len << "\n";
    }
    auto end_all = steady_clock::now();
    double elapsed = chrono::duration<double>(end_all - start_all).count();
    csv.close();
    cout << "All trials finished in " << elapsed << " seconds.\n";
    cout << "Results saved to: " << out_csv << "\n";

    cout << "\nQuick summary (first-level):\n";
    cout << "You can open CSV in Excel or parse it to compute aggregated success rates.\n";
    cout << "Columns: length, trial, key, freq_recovered_key, freq_letter_acc, freq_exact, freq_key_match,\n"
         << "         freq_time, known_prefix_len, kp_recovered_key, kp_letter_acc, kp_exact, kp_key_match, kp_time\n";
    cout << "\nSuggested next step: run a simple Python/R script to aggregate CSV by length and known_prefix_len\n";
    cout << "If you want, I can produce the aggregation script or convert this program to also print aggregated stats.\n";

    return 0;
}
