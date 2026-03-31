#include <iostream>
#include <vector>
#include <string>
#include <random>
#include <stdexcept>
#include <functional>

using namespace std;

struct Ciphertext {
    int R;
    int C;
};

class Encryptor {
public:
    virtual Ciphertext encrypt(string message, string key) = 0;
    virtual string decrypt(Ciphertext ciphertext, string key) = 0;
};

class HoneyEncryptor : public Encryptor {
private:
    vector<string> messages;
    vector<int> start_seeds;
    vector<int> end_seeds;
    mt19937 gen;

    int simple_hash(int R, string key) {
        hash<string> hasher;
        string combined = to_string(R) + key;
        unsigned long long h = hasher(combined);
        return (int)(h % 1000000ULL);
    }

public:
    HoneyEncryptor(const vector<string> plausible_messages)
        : gen(random_device{}())
    {
        if (plausible_messages.empty()) {
            throw invalid_argument("The list of plausible messages cannot be empty.");
        }

        messages = plausible_messages;

        int total_seeds = 1000000;
        int num_messages = (int)plausible_messages.size();

        start_seeds.reserve(num_messages);
        end_seeds.reserve(num_messages);

        for (int i = 0; i < num_messages; ++i) {
            int start_seed = (i * total_seeds) / num_messages;
            int end_seed   = ((i + 1) * total_seeds) / num_messages - 1;
            if (i == num_messages - 1) {
                end_seed = total_seeds - 1;
            }
            start_seeds.push_back(start_seed);
            end_seeds.push_back(end_seed);
        }
    }

    void print_valid_messages() {
        cout << "Please choose one of the following valid messages you provided:" << endl;
        for (int i = 0; i < (int)messages.size(); i++) {
            cout << " - " << messages[i] << endl;
        }
    }

    int encode(const string message) {
        for (int i = 0; i < (int)messages.size(); i++) {
            if (messages[i] == message) {
                uniform_int_distribution<int> distrib(start_seeds[i], end_seeds[i]);
                return distrib(gen);
            }
        }
        throw runtime_error("Message not found in the plausible messages.");
    }

    string decode(int seed) {
        for (int i = 0; i < (int)messages.size(); i++) {
            if (seed >= start_seeds[i] && seed <= end_seeds[i]) {
                return messages[i];
            }
        }
        throw runtime_error("Seed out of range. This might indicate a hash collision or an issue.");
    }

    Ciphertext encrypt(string message, string key) override {
        int S = encode(message);
        uniform_int_distribution<int> distrib(0, 999999);
        int R = distrib(gen);
        int S_prime = simple_hash(R, key);
        int C = S ^ S_prime;
        return Ciphertext{R, C};
    }

    string decrypt(Ciphertext ciphertext, string key) override {
        int S_prime = simple_hash(ciphertext.R, key);
        int S = ciphertext.C ^ S_prime;
        return decode(S);
    }
};

int main() {
    int num_messages = 0;
    vector<string> plausible_messages;
    string input;

    cout << "How many plausible passwords will you provide? ";
    getline(cin, input);
    try {
        num_messages = stoi(input);
    } catch (...) {
        cout << "Invalid number input." << endl;
        return 1;
    }

    if (num_messages <= 0) {
        cout << "You must provide at least one plausible password." << endl;
        return 1;
    }

    for (int i = 0; i < num_messages; ++i) {
        string msg;
        cout << "Enter password #" << (i + 1) << ": ";
        getline(cin, msg);
        plausible_messages.push_back(msg);
    }

    try {
        HoneyEncryptor honey_encryptor(plausible_messages);

        string original_message;
        string correct_key;
        string incorrect_key;

        honey_encryptor.print_valid_messages();
        cout << "\nEnter the message to encrypt: ";
        getline(cin, original_message);

        cout << "Enter the correct secret key: ";
        getline(cin, correct_key);

        cout << "Enter an attacker's incorrect key guess: ";
        getline(cin, incorrect_key);

        cout << "\n\nEncrypting with the correct key : " << endl;
        Ciphertext encrypted_data = honey_encryptor.encrypt(original_message, correct_key);
        cout << "Ciphertext (R, C): (" << encrypted_data.R << ", " << encrypted_data.C << ")" << endl;

        cout << "\n\nDecrypting with the CORRECT key : " << endl;
        string decrypted_message_correct = honey_encryptor.decrypt(encrypted_data, correct_key);
        cout << "Decrypted Message: " << decrypted_message_correct << endl;

        if (decrypted_message_correct == original_message) {
            cout << "Original message was recovered correctly." << endl;
        } else {
            cout << "Message was not recovered." << endl;
        }

        cout << "\n\nAttacker decrypting with the INCORRECT key : " << endl;
        try {
            string decrypted_message_incorrect = honey_encryptor.decrypt(encrypted_data, incorrect_key);
            cout << "Decrypted Message: " << decrypted_message_incorrect << endl;
            if (decrypted_message_incorrect != original_message) {
                cout << "\nThe attacker got a plausible-looking password but the key was wrong, so the recovered password differs." << endl;
            }
        } catch (...) {
            cout << "Attacker decryption failed." << endl;
        }
    } catch (...) {
        cout << "\nAn error occurred." << endl;
        cout << "Please check your inputs and try again." << endl;
    }

    return 0;
}
