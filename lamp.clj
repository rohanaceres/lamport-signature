(ns your-namespace
  (:import [java.security MessageDigest]))

(defn generate-sha256-hash [data]
  (let [sha256-hash (MessageDigest/getInstance "SHA-256")]
    (.update sha256-hash (.getBytes data "UTF-8"))
    (let [hash-bytes (.digest sha256-hash)]
      (apply str (map #(format "%02x" %) hash-bytes)))))

(defn hex-string-to-binary [hex-string]
  (try
    (let [byte-data (byte-array (map #(Integer/parseInt % 16) (partition 2 hex-string)))
          binary-representation (apply str (map #(format "%04s" (Integer/toBinaryString %)) byte-data))
          byte-array (byte-array (map #(if (= % \1) 1 0) binary-representation))]
      byte-array)
    (catch NumberFormatException e
      (throw (ex-info "Invalid hexadecimal string" {:cause e})))))

(defn generate-secret-key []
  (let [random-int (rand-int 9999999999)
        key (apply str (repeatedly 256 #(generate-sha256-hash (str random-int))))
        ]
    key))

(defn generate-public-key [priv]
  (let [n 64
        chunks (partition n priv)
        public-key (apply str (map #(generate-sha256-hash %) chunks))
        ]
    public-key))

(defn get-signature [input secret-1 secret-2]
  (let [signature (apply str (map (fn [i]
                                      (if (= i \0)
                                        secret-1
                                        secret-2))
                                    input))]
    signature))

(defn check-message [message signature pub-1 pub-2]
  (let [n 64
        sig-chunks (partition n signature)
        pub-1-chunks (partition n pub-1)
        pub-2-chunks (partition n pub-2)
        success? (reduce (fn [success? [m selected-chunk]]
                            (let [temp (generate-sha256-hash (->> selected-chunk (.getBytes "UTF-8")))]
                              (if (not= temp m)
                                (do (println (str "Signature failure. Iteration: " main-index))
                                    false)
                                success?)))
                          true
                          (map vector message pub-1-chunks))]
    (if success?
      (println "Signature checks."))))

(defn get-new-message-to-sign []
  (let [msg (str "Hi " (rand-int 9999999999))
        ]
    (hex-string-to-binary (generate-sha256-hash (.getBytes msg "UTF-8")))))

(defn compute-disclosure-of-a-secret-key [idx signature message hacked]
  (let [n 64
        sig-chunks (partition n signature)
        hacked-chunks (partition n hacked)
        ]
    (->> (map vector message sig-chunks hacked-chunks)
         (map (fn [[m sig-chunk hacked-chunk]]
                (if (= m idx)
                  sig-chunk
                  hacked-chunk)))
         (apply str))))

(defn -main []
  (let [secret-key-one (generate-secret-key)
        secret-key-two (generate-secret-key)
        public-key-one (generate-public-key secret-key-one)
        public-key-two (generate-public-key secret-key-two)
        hacked-secret-key-one ""
        hacked-secret-key-two ""
        full-disclosure? false]
    (while (not full-disclosure?)
      (let [hash-to-sign (get-new-message-to-sign)
            signature (get-signature hash-to-sign secret-key-one secret-key-two)]
        (println (str "Length of signature: " (count signature)))
        (check-message hash-to-sign signature public-key-one public-key-two)
        (let [hacked-secret-key-one (compute-disclosure-of-a-secret-key 0 signature hash-to-sign hacked-secret-key-one)
              hacked-secret-key-two (compute-disclosure-of-a-secret-key 1 signature hash-to-sign hacked-secret-key-two)]
          (when (and (= hacked-secret-key-one secret-key-one) (= hacked-secret-key-two secret-key-two))
            (println "Secret keys disclosed!")
            (setq full-disclosure? true)))))))
