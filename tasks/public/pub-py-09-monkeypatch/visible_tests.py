from solution import bounded_mean

def main():
    assert bounded_mean([1, 2, 3], 0, 10) == 2
    assert bounded_mean([10, 20], 0, 15) == 10
    assert bounded_mean([], 0, 10) == 0

if __name__ == "__main__":
    main()
