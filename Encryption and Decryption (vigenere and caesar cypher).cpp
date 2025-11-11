

#include <bits/stdc++.h>
using namespace std;

int letterVal(char c) { return toupper(c) - 'A'; }
char valLetter(int v) { return char('A' + (v % 26 + 26) % 26); }

string normalize(const string &s) {
    string out;
    for (char c : s) if (isalpha((unsigned char)c)) out.push_back(toupper(c));
    return out;
}

int compute_shift_from_key(const string &key10) {
    int sum = 0;
    for (char c : key10) sum += letterVal(c);
    return sum % 26;
}

// ---------- Vigenere (key length 10) ----------
string vigenere_encrypt(const string &plain, const string &key10) {
    string p = normalize(plain);
    string ct; ct.resize(p.size());
    int keylen = 10;
    for (size_t i = 0; i < p.size(); ++i) {
        int pj = letterVal(p[i]);
        int kj = letterVal(key10[i % keylen]);
        int v = (pj + kj) % 26;
        ct[i] = valLetter(v);
    }
    return ct;
}

string vigenere_decrypt(const string &vtext, const string &key10) {
    string pt; pt.resize(vtext.size());
    int keylen = 10;
    for (size_t i = 0; i < vtext.size(); ++i) {
        int v = letterVal(vtext[i]);
        int kj = letterVal(key10[i % keylen]);
        int p = (v - kj + 26) % 26;
        pt[i] = valLetter(p);
    }
    return pt;
}

// ---------- Caesar ----------
string caesar_shift(const string &text, int shift) {
    string out; out.resize(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        int v = letterVal(text[i]);
        out[i] = valLetter((v + shift) % 26);
    }
    return out;
}

string caesar_unshift(const string &text, int shift) {
    return caesar_shift(text, (26 - (shift % 26)) % 26);
}

// ---------- Combined encrypt/decrypt ----------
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

// ---------- English frequency (for scoring) ----------
const double englishFreq[26] = {
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153,
    0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056,
    2.758, 0.978, 2.360, 0.150, 1.974, 0.074
};

double english_chi_squared_score(const string &text) {
    vector<int> counts(26,0);
    for (char c : text) counts[letterVal(c)]++;
    int n = (int)text.size();
    if (n == 0) return 1e9;
    double chi2 = 0.0;
    for (int i=0;i<26;++i) {
        double observed = counts[i];
        double expected = englishFreq[i] * n / 100.0;
        double diff = observed - expected;
        chi2 += (diff*diff) / (expected + 1e-9);
    }
    return chi2;
}

// ---------- Attack: Known-plaintext ----------

bool attack_known_plaintext(const string &known_plain_norm, const string &ciphertext_norm,
                            string &recovered_key10, int &recovered_shift, string &recovered_plain) {
    
    int L = (int)known_plain_norm.size();
    int N = (int)ciphertext_norm.size();
    if (L == 0 || N == 0) return false;

    double bestScore = 1e18;
    bool success = false;
    string best_key;
    int best_s = 0;
    string best_plain;

    for (int s = 0; s < 26; ++s) {
        
        string v_candidate = caesar_unshift(ciphertext_norm, s);

        
        if (L < 1) continue;
        vector<int> keyNums(10, -1);
        for (int i = 0; i < min(L, N); ++i) {
            int kidx = i % 10;
            int v = letterVal(v_candidate[i]);
            int p = letterVal(known_plain_norm[i]);
            int k = (v - p + 26) % 26;
            if (keyNums[kidx] == -1) keyNums[kidx] = k;
            else {
                
                if (keyNums[kidx] != k) {
                    
                }
            }
        }
        
        string candKey="";
        for (int j=0;j<10;++j) {
            int kv = (keyNums[j] == -1) ? 0 : keyNums[j];
            candKey.push_back(valLetter(kv));
        }

        string plain_candidate = decrypt_combined(ciphertext_norm, candKey);
        double score = english_chi_squared_score(plain_candidate);
        if (score < bestScore) {
            bestScore = score;
            best_key = candKey;
            best_s = s;
            best_plain = plain_candidate;
            success = true;
        }
    }

    if (success) {
        recovered_key10 = best_key;
        recovered_shift = best_s;
        recovered_plain = best_plain;
    }
    return success;
}

// ---------- Attack: Frequency analysis (ciphertext-only, key length known=10) ----------
/*
 Strategy:
 1. Brute-force the Caesar shift s in 0..25.
 2. For each s, compute V_candidate = C - s.
 3. For each of the 10 streams (positions i mod 10), perform single-letter frequency
    analysis to guess the Vigenere key letter for that stream:
      - For stream letters, assume the most frequent corresponds to 'E' after undoing Vigenere.
      - Equivalent: for each possible k (0..25) compute chi-squared of stream shifted by k,
        choose k minimizing chi-squared (align stream to English distribution).
 4. Reconstruct key10 and test by decrypting whole ciphertext; score resulting plaintext.
 5. Pick overall best (lowest chi-squared).
*/
string attack_frequency_only(const string &ciphertext_norm) {
    int N = (int)ciphertext_norm.size();
    if (N == 0) return "";

    double globalBest = 1e18;
    string globalKey = "";
    string globalPlain = "";

    for (int s = 0; s < 26; ++s) {
        
        string v_candidate = caesar_unshift(ciphertext_norm, s);

        
        string candKey="";
        for (int pos = 0; pos < 10; ++pos) {
            
            vector<int> counts(26,0);
            int total = 0;
            for (int i = pos; i < N; i += 10) {
                counts[letterVal(v_candidate[i])]++; total++;
            }
            if (total == 0) { candKey.push_back('A'); continue; }

            double bestChi = 1e18; int bestK = 0;
            for (int k = 0; k < 26; ++k) {
                
                double chi2 = 0.0;
                for (int a = 0; a < 26; ++a) {
                    int shiftedIndex = (a + k) % 26;
                    double observed = counts[shiftedIndex];
                    double expected = englishFreq[a] * total / 100.0;
                    double diff = observed - expected;
                    chi2 += (diff*diff) / (expected + 1e-9);
                }
                if (chi2 < bestChi) { bestChi = chi2; bestK = k; }
            }
            candKey.push_back(valLetter(bestK));
        }

        string plain_candidate = decrypt_combined(ciphertext_norm, candKey);
        double score = english_chi_squared_score(plain_candidate);
        if (score < globalBest) {
            globalBest = score;
            globalKey = candKey;
            globalPlain = plain_candidate;
        }
    }
    
    return globalPlain + "\n[RecoveredKey=" + globalKey + "]";
}

// ---------- Example usage and small driver ----------
int main() {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    cout << "Vigenere(10-char key) + Caesar(computed shift) cipher demo\n\n";

    string key10;
    cout << "Enter 10-letter key (A-Z) (example: CRYPTOBOOK): ";
    getline(cin, key10);
    key10 = normalize(key10);
    if ((int)key10.size() != 10) {
        cerr << "Key must be exactly 10 letters after normalization. Exiting.\n";
        return 1;
    }

    cout << "Enter plaintext (letters allowed; non-letters are ignored):\n";
    string plaintext;
    getline(cin, plaintext);

    string ciphertext = encrypt_combined(plaintext, key10);
    cout << "\nCiphertext:\n" << ciphertext << "\n";

    string decrypted = decrypt_combined(ciphertext, key10);
    cout << "\nDecrypted (using correct key):\n" << decrypted << "\n";

    // Demonstrate known-plaintext attack (simple)
    cout << "\n-- Attack demo: Known-plaintext (provide first N chars that attacker knows)\n";
    cout << "Enter known plaintext prefix (what attacker knows of the start):\n";
    string known;
    getline(cin, known);
    known = normalize(known);
    string ct_norm = normalize(ciphertext);
    string rec_key;
    int rec_shift;
    string rec_plain;
    bool ok = attack_known_plaintext(known, ct_norm, rec_key, rec_shift, rec_plain);
    if (ok) {
        cout << "\nKnown-plaintext attack result:\nRecovered key (partial/guessed): " << rec_key
             << "\nRecovered shift: " << rec_shift
             << "\nRecovered plaintext (best candidate):\n" << rec_plain << "\n";
    } else {
        cout << "\nKnown-plaintext attack failed (not enough data).\n";
    }

    // Demonstrate frequency-only attack
    cout << "\n-- Frequency-analysis (ciphertext-only) attack (assumes keylen=10)\n";
    string freqResult = attack_frequency_only(ct_norm);
    cout << "\nFrequency attack result (plaintext + recovered key):\n" << freqResult << "\n";

    cout << "\nProgram finished.\n";
    return 0;
}
